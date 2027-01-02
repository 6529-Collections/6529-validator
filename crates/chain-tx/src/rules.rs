//! The rule set in force at a block's slot: every value of CHAIN-SPEC 3.2,
//! and what the stateless checks accept (CHAIN-SPEC 1.3: every check uses
//! the values in force at the block's slot, where P40 §1.3 read the Params
//! of the signed rule version).
//!
//! `Rules` holds each key of rule version 1 under its spec name in snake
//! case, so execution reads its values from here. `params` and
//! `apply_params` are its RuleParams form (3.2's keyed values, `params`
//! below), and `faults` lists the 3.2 rules a rule set breaks:
//! `values_valid` is true when it breaks none.
//!
//! It accepts a transaction signed under any rule version from
//! `min_tx_rule_version` up to its own; a step that changes what an
//! operation means raises the minimum, so an older accepted version always
//! means the same thing, and a step that changes only a parameter leaves
//! pending transactions valid (CHAIN-SPEC). `Rules::v1` is the chain's
//! first rule version.

#[cfg(any(test, feature = "test-clock"))]
pub(crate) mod rule19;

use crate::consensus::{
    AUTH_ITEM_FIXED, AUTH_ITEM_PER_KEY, MAX_AUTH_KEYS, MAX_COMMITTEES_PER_SLOT, MAX_ROSTER_KEYS, MAX_VOTE_COUNTS,
    VOTE_ITEM_FIXED,
};
use crate::hash::B32;
use crate::ids;
use crate::ops::{budget, code, ACCEPT_NONE, GRANTEE_KEY};

/// A body section's cap, `sectionCap.n` (keys 0x0211-0x021D):
/// `SectionCap(uint16 maxItems, uint32 maxBytes, uint64 maxRu)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SectionCap {
    pub max_items: u16,
    pub max_bytes: u32,
    pub max_ru: u64,
}

/// D113's exclusion ladder (`incidentLadder`, key 0x0409, CHAIN-SPEC 8.5):
/// `IncidentLadder(uint16 first, uint16 second, uint16 third, uint16
/// lookbackDays, uint16 marginDays)`, the exclusion periods in days, the
/// look-back that sets the step and D114's margin, unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IncidentLadder {
    pub first: u16,
    pub second: u16,
    pub third: u16,
    pub lookback_days: u16,
    pub margin_days: u16,
}

/// The Ethereum input's start (`ethStart`, key 0x1201, rule version 13; P61
/// "Ethereum input: rule version 13"): `EthStart(uint64 number, bytes32
/// hash, uint64 timestamp)`, an Ethereum block final when the release that
/// first ships rule version 13's entry was cut. The opening step writes it
/// as `EthInput[0]`'s head; no later entry changes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthStart {
    pub number: u64,
    pub hash: B32,
    /// Ethereum's, in seconds.
    pub timestamp: u64,
}

/// A fee resource, `feeResource.id` (key 0x0710 + id, hook 14):
/// `FeeResource(uint8 kind, uint16 sectionId, uint64 targetPerSlot, uint64
/// maxPerBlock, uint128 minBaseFee, uint16 changeDenominator)`. chain-econ's
/// `fees::FeeResource` prices blocks with the same values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeResourceParams {
    /// 1 stored bytes, 2 RU.
    pub kind: u8,
    pub section_id: u16,
    pub target_per_slot: u64,
    pub max_per_block: u64,
    pub min_base_fee: u128,
    pub change_denominator: u16,
}

/// The first twelve positions retain their historical parameter numbers.
pub const FIRST_SECTIONS: usize = 12;
/// STORE_ATTACHMENT has a byte limit and pays through its TXS item.
pub const SECTIONS: usize = 13;

/// Body section 6, TXS: the user transactions.
pub const SECTION_TXS: u16 = 6;
/// Body section 2, SYSTEM: the TDH_DAILY_APPLY and, from rule version 5,
/// the TDH_ATTEST items (2.4, 5.3, 8.10).
pub const SECTION_SYSTEM: u16 = 2;
/// The VOTES and AUTH sections (CHAIN-SPEC 2.4, 8.1, 8.3).
pub const SECTION_VOTES: u16 = 3;
pub const SECTION_AUTH: u16 = 4;
/// FAULTS, the evidence section (2.4, 8.5).
pub const SECTION_FAULTS: u16 = 5;

/// A fee resource's kinds.
pub const KIND_BYTES: u8 = 1;
pub const KIND_RU: u8 = 2;

/// Rule version 5's fee resources (P61 3.2): rule
/// version 1's two TXS resources, each `minBaseFee` 100 times lower, 1.6e12
/// a byte and 1.6e10 an RU, with kind, section, target, maximum and
/// denominator unchanged. Rule version 5's entry sets both keys
/// (`schedule::rule_v5_fee_params`).
pub const RULE_V5_FEE_RESOURCES: [(u8, FeeResourceParams); 2] = [
    (
        1,
        FeeResourceParams {
            kind: KIND_BYTES,
            section_id: SECTION_TXS,
            target_per_slot: 8_192,
            max_per_block: 15_760,
            min_base_fee: 1_600_000_000_000,
            change_denominator: 8,
        },
    ),
    (
        2,
        FeeResourceParams {
            kind: KIND_RU,
            section_id: SECTION_TXS,
            target_per_slot: 10_000_000,
            max_per_block: 20_000_000,
            min_base_fee: 16_000_000_000,
            change_denominator: 8,
        },
    ),
];

/// The rule set in force: CHAIN-SPEC 3.2's values, each named after its
/// key, and the rule version's own definitions of what the stateless checks
/// accept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    /// The rule version in force.
    pub version: u32,
    /// The network this node runs (P28 §3.1). Not a rule value.
    pub network_id: B32,

    // 0x01 the slot clock.
    /// slotMs (0x0101).
    pub slot_ms: u32,
    /// slotsPerEpoch (0x0102).
    pub slots_per_epoch: u16,
    /// blockSendMs (0x0103).
    pub block_send_ms: u32,
    /// voteDeadlineMs (0x0104).
    pub vote_deadline_ms: u32,
    /// backupDelayMs (0x0105, rule version 4, 8.2): above 0, each slot has
    /// a backup maker, which makes the slot's block at this time into the
    /// slot when its head holds none; 0, no backup. Rule versions 1 to 3
    /// don't register it, and their rule sets hold 0 (`backup_delay`).
    pub backup_delay_ms: u32,

    // 0x02 sizes.
    /// blockMaxBytes (0x0201): the cap on the whole Block v1.
    pub block_max_bytes: u32,
    /// blockMaxHomeBytes (0x0202).
    pub block_max_home_bytes: u32,
    /// paddedVoteBytes (0x0203).
    pub padded_vote_bytes: u32,
    /// maxTxBytes (0x0204): the whole SignedTx, signatures included.
    pub max_tx_bytes: usize,
    /// consensusReserveBytes (0x0205).
    pub consensus_reserve_bytes: u32,
    /// sectionCap.1 to sectionCap.13 (0x0211-0x021D), section n at n - 1.
    pub section_caps: [SectionCap; SECTIONS],

    // 0x03 network values.
    /// holdMs (0x0301).
    pub hold_ms: u32,
    /// aggregateForwardBound (0x0302).
    pub aggregate_forward_bound: u16,
    /// voteMsgsPerVoteMessage (0x0303).
    pub vote_msgs_per_vote_message: u16,
    /// voteMessagesPerCommittee (0x0304).
    pub vote_messages_per_committee: u16,
    /// blockTopicDegree (0x0305).
    pub block_topic_degree: u16,
    /// txTopicDegree (0x0306).
    pub tx_topic_degree: u16,
    /// blockPushCount (0x0307).
    pub block_push_count: u16,
    /// sessionClientsPerHome (0x0308).
    pub session_clients_per_home: u16,
    /// voteSubnets (0x0309).
    pub vote_subnets: u16,
    /// holdRandomWaitMs (0x030A).
    pub hold_random_wait_ms: u32,
    /// txTopicMaxItems (0x030B): the most transactions one message of the
    /// transaction topic carries (3.5).
    pub tx_topic_max_items: u16,
    /// txTopicMaxBytes (0x030C): the most bytes one such message carries,
    /// at least maxTxBytes so one transaction fits (3.5).
    pub tx_topic_max_bytes: u32,

    // 0x04 committees and votes.
    /// committeeCap (0x0401).
    pub committee_cap: u16,
    /// maxCommitteesPerSlot (0x0402).
    pub max_committees_per_slot: u16,
    /// minVoteWeight (0x0403).
    pub min_vote_weight: u64,
    /// voteInclusionEpochs (0x0404).
    pub vote_inclusion_epochs: u16,
    /// maxValidatorKeysPerAccount (0x0405).
    pub max_validator_keys_per_account: u16,
    /// maxRosterKeys (0x0406): the keys a day's roster holds at most.
    pub max_roster_keys: u16,
    /// rosterFixMs (0x0407): the next day's roster is fixed at the first
    /// epoch start at or after this time into the day.
    pub roster_fix_ms: u32,
    /// faultWindowDays (0x0408): evidence may name the block's day and
    /// this many days before it.
    pub fault_window_days: u16,
    /// incidentLadder (0x0409).
    pub incident_ladder: IncidentLadder,
    /// faultExclusionFrom (0x040A): the first ladder step at which a chain
    /// fault excludes the account, 0 for never (8.5).
    pub fault_exclusion_from: u8,
    /// safetyExclusion (0x040B): 1, a class-S incident excludes and
    /// forfeits at step 3 whatever `fault_exclusion_from` is; 0, class S
    /// follows it as any fault does (8.5).
    pub safety_exclusion: u8,
    /// proposerWindowEpochs (0x040C, rule version 3, 8.2): above 0, the
    /// proposer comes from the keys whose votes the chain included in that
    /// many epochs before the vote inclusion epochs (D180); 0 keeps rule
    /// version 1's draw. Rule versions 1 and 2 don't register it, and their
    /// rule sets hold 0 (`proposer_window`).
    pub proposer_window_epochs: u16,

    // 0x05 fork choice and finality.
    /// forkChoiceVersion (0x0501).
    pub fork_choice_version: u16,
    /// proposerBoostPct (0x0502).
    pub proposer_boost_pct: u16,
    /// finalityNum, finalityDen (0x0503, 0x0504).
    pub finality_num: u16,
    pub finality_den: u16,
    /// floorNum, floorDen (0x0505, 0x0506).
    pub floor_num: u16,
    pub floor_den: u16,
    /// activeWindowMs (0x0507).
    pub active_window_ms: u64,
    /// leaseMs (0x0508).
    pub lease_ms: u64,
    /// capBps (0x0509).
    pub cap_bps: u16,
    /// capMinParties (0x050A).
    pub cap_min_parties: u16,
    /// proposerBoostWindowBps (0x050B).
    pub proposer_boost_window_bps: u16,

    // 0x06 transactions and operation parameters.
    /// minTxRuleVersion (0x0601): the oldest rule version a transaction
    /// may sign (P28 §7.4).
    pub min_tx_rule_version: u32,
    /// maxValidityMs (0x0602), P28 §7.4.
    pub max_validity_ms: u64,
    /// maxTxWork (0x0603), in RU.
    pub max_tx_work: u64,
    /// nonceWindow (0x0604): nonces past `next` a mempool holds.
    pub nonce_window: u16,
    /// maxSessionLifetimeMs (0x0605), P31 §9.2.
    pub max_session_lifetime_ms: u64,
    /// maxSessionKeys (0x0606): ACTIVE session keys per principal.
    pub max_session_keys: u16,
    /// maxGrants (0x0607): live grants per grantor.
    pub max_grants: u16,
    /// maxRatingsPerRater (0x0608).
    pub max_ratings_per_rater: u32,
    /// maxVoteAbs (0x0609): the largest absolute rating (P40 §5.7).
    pub max_vote_abs: u64,
    /// handleCooldownMs (0x060A).
    pub handle_cooldown_ms: u64,
    /// handleAdoptionWindowMs (0x060B).
    pub handle_adoption_window_ms: u64,
    /// pendingExpiryMs (0x060C).
    pub pending_expiry_ms: u64,
    /// maxPendingPerSender, maxPendingPerRecipient (0x060D, 0x060E).
    pub max_pending_per_sender: u16,
    pub max_pending_per_recipient: u16,
    /// maxPayoutRecipients (0x060F): the most recipients of one payout
    /// route (1.11).
    pub max_payout_recipients: usize,
    /// maxPayoutCredits (0x0610): credits one account's routes make per
    /// settle (1.11).
    pub max_payout_credits: u16,
    /// recoveryDelayMs (0x0611).
    pub recovery_delay_ms: u64,
    /// minPendingAmount (0x0612): the smallest credit that may pend (1.10),
    /// in base units. The handler's value, not admission's: a
    /// BALANCE_TRANSFER credit below it to an address that never signed
    /// fails 0x2906, and a payout share goes to the account itself.
    pub min_pending_amount: u128,
    /// maxWalletsPerIdentity (0x0613).
    pub max_wallets_per_identity: u8,
    /// maxSharedMembers (0x0614): the most members a policy names (1.9), a
    /// step-6 limit.
    pub max_shared_members: usize,
    /// policyDelayMs (0x0615).
    pub policy_delay_ms: u64,
    /// maxProposalMs (0x0616).
    pub max_proposal_ms: u64,
    /// maxOpenProposals (0x0617).
    pub max_open_proposals: u8,
    /// seniorDays (0x0618): a wallet bound this many days is senior (5.7).
    pub senior_days: u8,
    /// keepWaitMs (0x0619): a held identity's KEEP round (5.7).
    pub keep_wait_ms: u64,
    /// maxMergedAliases (0x061A): the entries of one identity's
    /// `mergedFrom` (5.7).
    pub max_merged_aliases: u8,
    /// importFileHash (0x061B, [6]): the Identities v1 file's keccak256;
    /// zero, no file (1.14).
    pub import_file_hash: B32,
    /// rejoinWaitMs (0x061C, [6]): a removed wallet's wait before it joins
    /// another identity or creates one (1.14).
    pub rejoin_wait_ms: u64,
    /// importRecordsPerBlock (0x061D, [6]): the import's records a block
    /// (1.14); both imports together from rule version 7 (1.15).
    pub import_records_per_block: u32,
    /// memberChangeDelayMs (0x061E, [control]): how long a control change
    /// signed by fewer than half of an identity's senior wallets waits, and
    /// how long a one-wallet join is probationary (the identity control
    /// rule, `control_rule`).
    pub member_change_delay_ms: u64,
    /// wavesImportFileHash (0x0660, [7]): the Waves v1 file's keccak256;
    /// zero, no file (1.15). The waves key (`waves`).
    pub waves_import_file_hash: B32,
    /// handleFixFileHash (0x0695, [13]): the Handle fixes v1 file's
    /// keccak256; zero, no file (P61 "Handle corrections: rule version
    /// 13"). Only a rule set that registers the key sets it.
    pub handle_fix_file_hash: B32,
    /// maxDecisionsPerWave (0x0661, [7]): a wave's decisions that are not
    /// ARCHIVED (1.16).
    pub max_decisions_per_wave: u16,
    /// maxEntriesPerAuthor (0x0662, [7]): the most a decision's own
    /// `maxEntriesPerAuthor` may be (1.16).
    pub max_entries_per_author: u8,
    /// minGapMs, maxGapMs (0x0663, 0x0664, [7]): a decision's least and most
    /// gap between results (1.16).
    pub min_gap_ms: u64,
    pub max_gap_ms: u64,
    /// maxTimeLockMs (0x0665, [7]): a decision's longest score window
    /// (1.16).
    pub max_time_lock_ms: u64,
    /// maxLivePauses (0x0666, [7]): a decision's live pauses (1.16).
    pub max_live_pauses: u16,
    /// maxActiveEntries (0x0667, [7]): a decision's ACTIVE entries (1.16).
    pub max_active_entries: u16,
    /// maxVotesPerVoter (0x0668, [7]): a voter's live votes in a decision
    /// (1.16).
    pub max_votes_per_voter: u16,
    /// maxGranteesPerTx (0x0680, [pTDH]): a PTDH_GRANT's grantees (P65
    /// section 11). The pTDH row's key (`ptdh`).
    pub max_grantees_per_tx: u16,
    /// maxGrantsPerGrantor (0x0681, [pTDH]): a grantor's grants, ENDED ones
    /// until deleted included, which bounds its daily cut walk.
    pub max_grants_per_grantor: u32,
    /// maxScopeItems (0x0682, [pTDH]): a scope's list items together.
    pub max_scope_items: u8,
    /// maxNarrowScopes (0x0683, [pTDH]): a grantor's WAVE and DECISION
    /// keys, which bounds the cap walk and the grant scan's recompute.
    pub max_narrow_scopes: u16,
    /// maxRevokesPerTx (0x0684, [pTDH]): a PTDH_REVOKE's grants.
    pub max_revokes_per_tx: u8,
    /// minGrantAmount (0x0685, [pTDH]): the least amount a grant carries.
    pub min_grant_amount: u64,
    /// grantScanWaitMs (0x0686, [pTDH]): how long a day's vote scan waits
    /// for that day's grant scan, and the grant scan's phase 3 for P69's
    /// group queue (P65 section 8).
    pub grant_scan_wait_ms: u64,
    /// maxEscrowMs (0x0653, [escrow]): how far an escrow's deadline may lie
    /// after its create's `notBefore` (P61 "Escrow: rule version 11").
    pub max_escrow_ms: u64,
    /// escrowSettleMarginMs (0x0655, [escrow]): the least a prize's deadline
    /// lies after its result time, so its count can be sent.
    pub escrow_settle_margin_ms: u64,
    /// escrowEndRetries (0x0656, [escrow]): how many times ESCROW_END
    /// postpones a prize whose result time is still open.
    pub escrow_end_retries: u8,
    /// heldFromRuleVersion (0x065C, [11]): the rule version of the row that
    /// opens held transfers (P61 "Held transfers from addresses: rule
    /// version 11"). A BALANCE_TRANSFER signed for a lower one whose credit
    /// would now be held fails 0x290E at step 9. Read only where the rule
    /// set registers it.
    pub held_from_rule_version: u32,
    /// assetCreateFee (0x1005, uint128, 0 to 21e27): what ASSET_CREATE moves
    /// from the signing wallet to FEE_POOL besides its fee (catalogue F.0
    /// rule F). 0 skips the check and the move. Registered by the row that
    /// opens created assets (`params::KEYS_ASSETS`).
    pub asset_create_fee: u128,
    /// poolCreateFee (0x1007, uint128, 0 to 21e27): what POOL_CREATE moves
    /// from the signing wallet to FEE_POOL besides its fee (catalogue F.0
    /// rule F; P61 "Pools"). 0 skips the check and the move. Registered by
    /// the row that opens pools (`params::KEYS_POOLS`).
    pub pool_create_fee: u128,
    /// minLiquidity (0x1009, uint64, 1 to 1,000,000): the shares
    /// POOL_CREATE locks for good at holder kind 24 POOL_LOCKED, so a
    /// pool's shares never reach 0 (P61 "Pools", catalogue F.7).
    pub min_liquidity: u64,
    /// proposalFormsFromRuleVersion (0x0649, [15], proposed): proposal
    /// actions' gate (`proposal_actions`). A PROPOSAL_APPROVE or
    /// PROPOSAL_EXECUTE at opVersion 1 signed for a lower rule version fails
    /// 0x2215 at step 9. 0 where the rule set doesn't register it, which
    /// gates nothing.
    pub proposal_forms_from_rule_version: u32,
    /// everydayReserve (0x0690, the wallet rules' key, rule version 9,
    /// proposed): what a wallet with a policy keeps after an EVERYDAY
    /// payment and its maxFee, and after any charge its daily fee allowance
    /// counts (0x0217).
    pub everyday_reserve: u128,
    /// holdWindowFactor (0x0691, [16], delayed large payments): a wallet's
    /// window is this many times its daily limit (`holds::window_size`).
    pub hold_window_factor: u16,
    /// holdDelayMs (0x0692, [16]): a hold is due this long after it is made.
    pub hold_delay_ms: u64,
    /// holdLifeMs (0x0693, [16]): a due hold may be sent for this long.
    pub hold_life_ms: u64,
    /// walletCosignFromRuleVersion (0x0694, [17]): the rule version of the
    /// row that opens co-signing through a wallet's own rules (P61
    /// "Co-signing through a wallet's own rules: rule version 17"). A
    /// transaction of a shared account or of an identity with a policy
    /// signed for a lower one, in which a member wallet with rules takes
    /// part, fails 0x0205 at step 9 (`cosign`). Read only where the
    /// definition opens the section (`Rules::wallet_cosign`), whose row
    /// registers the key.
    pub wallet_cosign_from_rule_version: u32,
    /// ethApprovalLifetimeMs (0x0639, [18]): how long a proven approval's
    /// record lives (`approvals`). Read only where the definition opens
    /// contract wallets' approvals, whose row registers the key.
    pub eth_approval_lifetime_ms: u64,
    /// approvalsContract (0x063A, [18]): the approvals contract the chain
    /// reads on Ethereum; zero closes keyType 3 and APPROVAL_PROVE
    /// (`approvals::contract_wallets`, `approvals::prove_open`).
    pub approvals_contract: [u8; 20],
    /// approvalFactsUntil (0x063B, [18]): seconds; a word proven at a header
    /// whose time is at or past it counts no approval (`approvals`).
    pub approval_facts_until: u64,
    /// networkSlowNum and networkSlowDen (0x0643 and 0x0644, [19]): the
    /// share of the required weight a NETWORK vote passes on after
    /// networkDelayMs (`network`). Read only where the definition runs the
    /// NETWORK forms (`Rules::network`), whose row registers the keys.
    pub network_slow_num: u16,
    pub network_slow_den: u16,
    /// networkDelayMs (0x0645, [19]): the slow path's wait from `queuedMs`.
    pub network_delay_ms: u64,
    /// networkProposeBps (0x0646, [19]): the active weight a NETWORK
    /// proposer's roster entries hold, in basis points of W - F.
    pub network_propose_bps: u16,
    /// handleMinTdh (0x065D, [8]): the TDH an identity's seasoned wallets
    /// hold for its HANDLE_CLAIM (`handles`).
    pub handle_min_tdh: u64,
    /// handleClaimWaitMs (0x065E, [8]): the block time between an identity's
    /// HANDLE_CLAIMs.
    pub handle_claim_wait_ms: u64,
    /// handleSeasonDays (0x065F, [8]): the TDH cycles a wallet stays bound
    /// before its TDH backs a HANDLE_CLAIM.
    pub handle_season_days: u16,
    /// handleMinLevel (0x0696, [21]) for ordinary handles.
    pub handle_min_level: u16,
    /// The 6529 NFT's keys (catalogue F.7, NF1.9; `params::KEYS_NFT`),
    /// registered by the row that opens the NFT: maxMintRecipients
    /// (0x1001), the entries one NFT_MINT carries; maxRoyaltyBps (0x1002),
    /// the most a class's two resale rates sum to; collectionCreateFee
    /// (0x1006) and workCreateFee (0x1018), what COLLECTION_CREATE and
    /// WORK_CREATE move from the signing wallet to FEE_POOL (rule F, 0
    /// skips the check and the move); maxWorkCreators (0x1010),
    /// maxWorkClasses (0x1011) and maxSplitRecipients (0x1012), a work's
    /// lists; maxMintUnits (0x1013), the numbered units of a FIXED mint;
    /// draftLifeMs (0x1017), how long a draft may wait for its creators;
    /// maxWindowMs (0x1019), a class's longest window.
    pub max_mint_recipients: u16,
    pub max_royalty_bps: u16,
    pub collection_create_fee: u128,
    pub max_work_creators: u8,
    pub max_batch_fills: u8,
    pub max_allowance_ms: u64,
    pub max_grants_per_unit: u8,
    pub max_set_members: u8,
    pub custody_max_ms: u64,
    pub max_grant_ms: u64,
    pub max_script_bytes: u32,
    pub max_library_bytes: u32,
    pub standing_max_seats: u16,
    pub standing_min_days: u16,
    pub standing_notice_days: u16,
    pub standing_notice_max_days: u16,
    pub standing_notice_bytes_per_day: u64,
    pub standing_claim_window_days: u16,
    pub standing_max_nodes: u8,
    pub standing_window_days: u8,
    pub standing_swap_days: u8,
    pub max_participants: u16,
    pub store_audit_days: u8,
    pub store_join_openings: u8,
    pub store_audit_openings: u8,
    pub store_seed_keep_days: u16,
    pub store_min_bytes: u64,
    pub store_max_bytes: u64,
    pub store_move_min_days: u8,
    pub max_attesters: u8,
    pub store_reveal_share_bps: u16,
    pub standing_seed_lead_ms: u64,
    pub max_machine_states: u8,
    pub max_machine_transitions: u8,
    pub max_script_deps: u8,
    pub max_attest_body_bytes: u16,
    pub max_attest_slots: u8,
    pub max_mirrors: u8,
    pub endow_draw_bps: u16,
    pub endow_draw_gap_ms: u64,
    pub endow_holder_age_ms: u64,
    pub max_lock_ms: u64,
    pub max_slots_per_work: u8,
    pub max_recipes_per_work: u8,
    pub max_recipe_inputs: u8,
    pub max_recipe_outputs: u8,
    pub max_citations: u8,
    pub max_work_classes: u8,
    pub max_split_recipients: u8,
    pub max_mint_units: u16,
    pub draft_life_ms: u64,
    pub work_create_fee: u128,
    pub max_window_ms: u64,
    /// The 6529 NFT's held sends (catalogue NF1.4, NF1.9): the open
    /// receipts an address may receive (maxReceiptsPerRecipient, 0x1014)
    /// and send (maxReceiptsPerSender, 0x1015), and how long a receipt
    /// waits before it goes back (receiptExpiryMs, 0x1016).
    pub max_receipts_per_recipient: u32,
    pub max_receipts_per_sender: u32,
    pub receipt_expiry_ms: u64,
    /// The 6529 NFT market's keys (catalogue F.7, NF2.9;
    /// `params::KEYS_MARKET`), registered by the row that opens the market:
    /// maxOpenOrdersPerMaker (0x1003), a maker's open stored orders;
    /// maxOrderMs (0x1004), the longest an order lives from the block that
    /// stores it.
    pub max_open_orders_per_maker: u16,
    pub max_order_ms: u64,
    /// AUDIT_REF_MAX (0x0B6D, 6529 AI's part A): the most AuditRefs a
    /// MODEL_REGISTER carries. The model list accepts no reference before
    /// the schedule opens the audit panel at rule version 20.
    pub audit_ref_max: u8,
    /// 6529 AI's paid channels' keys (P61 "6529 AI's paid channels: rule
    /// version 15", 3.2's [15]; `params::KEYS_AI_CHANNELS`), registered by
    /// the row that opens the channels: CH_MIN_DEPOSIT (0x0B60) and
    /// CH_MAX_DEPOSIT (0x0B61), the least and the most a channel locks, in
    /// base units, which step 6 reads; CH_MIN_LIFETIME (0x0B63) and
    /// CH_MAX_LIFETIME (0x0B64), the shortest and longest time in ms from a
    /// channel's opening to its end date, and CH_GRACE (0x0B65), the time
    /// after it in which claims and closes still count, which CHANNEL_OPEN's
    /// handler reads and stores in the channel.
    pub ch_min_deposit: u128,
    pub ch_max_deposit: u128,
    pub ch_min_lifetime: u64,
    pub ch_max_lifetime: u64,
    pub ch_grace: u64,
    pub gap_min_ms: u64,
    // 0x12, the Ethereum input (rule version 13, [13]; P61 "Ethereum input:
    // rule version 13", "Reading Ethereum by proof: rule version 13"). The
    // row that opens the input registers them (`params::KEYS_ETHIN`); the
    // values below are its entry's, ethStart zero until the cut sets it.
    /// ethStart (0x1201): the opening's start.
    pub eth_start: EthStart,
    /// ethMinAgeMs (0x1202): a head's least age at the block that commits
    /// it, 12 minutes, under Ethereum's 12.8-minute finality.
    pub eth_min_age_ms: u32,
    /// ethKnownUntil (0x1203): the Ethereum timestamp, in seconds, from
    /// which the rule version knows no header format.
    pub eth_known_until: u64,
    /// ethHeaderKeepMs (0x1206): how long a committed head is kept.
    pub eth_header_keep_ms: u64,
    /// ethProofKeepMs (0x1207): how long a proof's record, and a header
    /// 0x0D01 recorded, are kept.
    pub eth_proof_keep_ms: u64,
    /// maxEthStepBytes (0x1208): the node bytes of one 0x0D02 step.
    pub max_eth_step_bytes: u32,
    /// ethInputFrozen (0x1209): 1 stops every head, 0x0D01 and 0x0D02.
    pub eth_input_frozen: u8,
    /// ethChainId (0x120E): the Ethereum chain the keys read, fixed for a
    /// network's life.
    pub eth_chain_id: u64,
    /// ethGridBlocks (0x120F): a head's number is a multiple of it.
    pub eth_grid_blocks: u32,
    /// ethAttestWindow (0x1210): grid numbers above the head that take
    /// attestations.
    pub eth_attest_window: u16,
    /// ethAttestItemsMax (0x1211): ETH_HEAD_ATTEST items in one block.
    pub eth_attest_items_max: u16,
    // Rule version 18's listed contracts, outbox and bridge ([18]; P61 1.24
    // "Listed contracts on the Ethereum input", 1.25 "Outbox" and 1.26
    // "Bridge"). The row that opens them registers `params::KEYS_ETHLINES`,
    // `KEYS_OUTBOX` and `KEYS_BRIDGE`; the values below are their entries',
    // but maxEthLines, 0 until its entry sets 32, which is the listed
    // contracts' switch (`eth_lines`).
    pub max_eth_lines: u16,
    pub eth_line_proof_ms: u64,
    pub eth_line_params: [crate::eth_lines::EthLineParam; 32],
    pub outbox_value_register: u16,
    pub outbox_end_tries: u8,
    pub bridge_window_sec: u64,
    pub max_bridge_lines: u16,
    pub max_line_contracts: u8,
    #[cfg(feature = "test-clock")]
    pub gateway_trial: Option<crate::actions::gateway::Trial>,
    pub bridge_min_divisor: u32,
    pub bridge_line_keys: [crate::bridge::BridgeLineKey; 8],
    pub bridge_contracts_keys: [crate::bridge::BridgeContractsKey; 8],
    // NF5 times in milliseconds for new liens and approvals.
    pub max_lien_ms: u64,
    pub lien_offer_ms: u64,
    pub min_refi_ms: u64,
    pub max_refi_ms: u64,
    pub approval_life_ms: u64,
    // NFT mirrors (NF6.13). The opening sets the limits and leaves all
    // three bridge slots unset.
    pub nft_bridges: [Option<crate::params::NftBridgeParam>; 3],
    pub max_nft_bridges: u8,
    pub nft_window_sec: u64,
    pub nft_return_wait_ms: u64,
    // Rule version 18's decision export and delivery jobs ([18]; P61 1.31,
    // "Decision export and delivery jobs", "The keys"). The row that opens
    // them registers `params::KEYS_DELIVERY`; the values below are its
    // entry's (`delivery::ENTRY`).
    pub outbox_window_min_sec: u32,
    pub outbox_window_max_sec: u32,
    pub outbox_notice_max_sec: u32,
    /// outboxOpenRegister (0x0F46): the open register's line, which an
    /// exported entry names; 0 until a release lists it.
    pub outbox_open_register: u16,
    pub export_claim_window_ms: u64,
    /// deliveryOpen (0x0F4A): 0 stops new exports and new jobs; the claim
    /// and the settle stay open (`accepts_op`).
    pub delivery_open: u8,
    pub export_notice_min_sec: u32,
    /// maxRepReads (0x0640): the REP reads one PROPOSAL_EXECUTE carries,
    /// so the most a policy's rule may need (1.12); at most 256, CE's
    /// bound.
    pub max_rep_reads: u32,
    /// policyFeePerDay (0x0650): the fees, in base units, an account with a
    /// policy may be charged in a day for transactions whose signers do not
    /// meet MONEY (1.9). Step 9's value: see
    /// `envelope::check_fee_allowance`.
    pub policy_fee_per_day: u128,
    /// maxSponsorMs (0x0651, [fee sponsors]): how far a fee allowance's
    /// `expiresAt` may lie after its set's `notBefore` (P61 "Fee sponsors:
    /// rule version 11").
    pub max_sponsor_ms: u64,
    /// sponsorFailStrikes (0x0652, [fee sponsors]): the failures a fee
    /// allowance pays for one beneficiary in a cycle day before that
    /// beneficiary may not use it that day.
    pub sponsor_fail_strikes: u8,

    // 0x07 fees.
    /// byteRu (0x0701): RU per transaction byte.
    pub byte_ru: u32,
    /// stateRuPerByte (0x0702): RU per byte of new state (5.4).
    pub state_ru_per_byte: u32,
    /// feeResource.id (0x0710 + id), ascending by id.
    pub fee_resources: Vec<(u8, FeeResourceParams)>,

    // 0x08 system work.
    /// systemWorkBps (0x0801): the system budget's share of TXS's RU
    /// maximum (`system_work_ru`).
    pub system_work_bps: u16,
    /// systemChunkItems (0x0802).
    pub system_chunk_items: u32,
    pub deadline_work_bps: u16,
    pub reclaim_items_max: u16,

    // 0x09 awards and vesting.
    /// issuanceRule (0x0901).
    pub issuance_rule: u16,
    /// issuanceStartDay (0x0902): entry 0's day.
    pub issuance_start_day: u32,
    /// proposerShareBps (0x0903).
    pub proposer_share_bps: u16,
    /// vestDivisor (0x0904).
    pub vest_divisor: u16,
    /// vestDust (0x0905).
    pub vest_dust: u128,
    /// feesVest (0x0906).
    pub fees_vest: bool,
    /// payoutCreditFee (0x0907): the fee each payout credit to anyone but
    /// the account carries (7.5).
    pub payout_credit_fee: u128,
    /// maxSettleCredits (0x0908): payout credits one day's settle makes
    /// over every account (7.5).
    pub max_settle_credits: u32,
    /// offRosterSettleDays (0x090A, 7.5): the fewest
    /// days between an off-roster account's walks, 1 to 31.
    pub off_roster_settle_days: u16,
    /// offRosterWorkBps (0x090B): the best-effort walk's share of each
    /// block's system budget, 1 to 10,000 (7.5).
    pub off_roster_work_bps: u16,
    /// vestRule (0x090C, rule version 3, 7.4): 1, rule version 1's
    /// release; 2, each award in equal parts over vestDivisor days (D181).
    /// Rule versions 1 and 2 don't register it, and their rule sets hold 1.
    /// This release doesn't run a value other than 1 (`rule_faults`'
    /// guard).
    pub vest_rule: u16,
    /// awardWalkDaysMax (0x090D, [6], 7.5 at P61 draft B): the most days
    /// the settle's walk catches up in one settle, 1 to 31; rule version
    /// 6's entry sets 7. Rule versions 1 to 5 don't register it, and their
    /// rule sets hold 0, no cap: a reader gates on the key's registration.
    pub award_walk_days_max: u16,
    /// currencyAsset (0x0909): the currency in force, which a transfer
    /// moves and a FEE budget names (3.2, 3.6): $fake6529's or $6529's
    /// assetId (`currencies`). Entry 0's is $fake6529, and only the switch
    /// changes it (3.4 rule 6).
    pub currency_asset: B32,

    // 0x0A TDH, randomness, retention.
    /// tdhApplyFromMs (0x0A01): the time into the day from which a block
    /// may carry the day's TDH_DAILY_APPLY (5.3). 7,200,000 (02:00 UTC)
    /// before rule version 5; rule version 5's entry sets 0.
    pub tdh_apply_from_ms: u32,
    /// randaoKeepMs (0x0A02).
    pub randao_keep_ms: u64,
    /// bodyRetentionFloorDays (0x0A03).
    pub body_retention_floor_days: u16,
    /// tdhAgreeMode (0x0A04, rule version 5): 0, a TDH day applies by the
    /// node's own computation, the equality rule of 2.8 step 7; 1, by the
    /// chain's attestations past the bar (8.10). Rule versions 1 to 4
    /// don't register it and run 0 (`tdh_agree_mode`); rule version 5's
    /// entry sets 1, and a later raise may set 0 again, the rollback.
    pub tdh_agree_mode: u8,
    /// tdhPendingDays (0x0A05, rule version 5): an attestation's day lies
    /// in `next - 1 .. next + tdhPendingDays - 1`, `next` the day the
    /// chain applies next (8.10).
    pub tdh_pending_days: u16,
    /// tdhAttestItemsMax (0x0A06, rule version 5): the most TDH_ATTEST
    /// items one block's SYSTEM section carries.
    pub tdh_attest_items_max: u16,
    /// tdhAttestKeysMax (0x0A07, rule version 5): the most keys new to a
    /// (day, round) one TDH_ATTEST item may name.
    pub tdh_attest_keys_max: u16,
    /// tdhFloorNum, tdhFloorDen (0x0A08, 0x0A09, rule version 5): the bar's
    /// floor, `weight x 3 > 2 x max(X, (W - F) x tdhFloorNum / tdhFloorDen)`
    /// under the round's roster (8.10), 3/4.
    pub tdh_floor_num: u16,
    pub tdh_floor_den: u16,

    // The rule version's definitions: no schedule key.
    /// (opType, opVersion) pairs the rule set runs (P40 §3.7 rule 5).
    pub ops: Vec<(u16, u16)>,
    /// Key types that may sign an envelope (P28 §7.8).
    pub key_types: Vec<u8>,
    /// Operations only a wallet signs: a session key signing one (key type
    /// 2, or key type 1 with a grant) is refused at step 5 with 0x020D
    /// (CHAIN-SPEC 1.3, 1.9-1.11).
    pub wallet_only_ops: Vec<u16>,
    /// The most co-signers (role 2) a transaction carries after role 0 on
    /// an operation a policy governs, for an account that holds one, an
    /// identity's or a shared account's (CHAIN-SPEC 1.3, 1.9); every other
    /// transaction carries none.
    pub max_cosigners: usize,
    /// Fee modes a signer with a principal may use (P28 §7.5).
    pub fee_modes: Vec<u8>,
    /// Fee modes a pre-identity wallet (principal zero) may use.
    pub pre_identity_fee_modes: Vec<u8>,
    /// CAPABILITY_GRANT: grantee kinds (1 KEY, 2 PRINCIPAL).
    pub grantee_kinds: Vec<u8>,
    /// CAPABILITY_GRANT: a session key's key types.
    pub grantee_key_types: Vec<u8>,
    /// CAPABILITY_GRANT: accept modes (1 NONE, 2 REQUIRED).
    pub accept_modes: Vec<u8>,
    /// CAPABILITY_GRANT: the flag bits a grant may set.
    pub grant_flags: u16,
    /// Whether a grant may name scopes (P40 §3.5). Rule version 1's may
    /// not: `scopes` must be empty (CHAIN-SPEC 1.3), so P40's scope check
    /// 0x1005 never applies.
    pub grant_scopes: bool,
    /// CAPABILITY_GRANT: the operation codes a grant may list.
    pub grant_ops: Vec<u16>,
    /// CAPABILITY_GRANT: the BudgetLimit kinds a grant may hold (P40 §5.1).
    pub budget_kinds: Vec<u8>,
    /// CAPABILITY_GRANT: whether a session key's grant must hold exactly
    /// one FEE budget in the fee asset, which everything its transactions
    /// charge counts against, tips included.
    pub grant_fee_budget_required: bool,
    /// CAPABILITY_GRANT: whether a session key's grant listing RATING_SET
    /// must hold a REP or NIC budget for its ratings to spend (CHAIN-SPEC
    /// 1.3). P40 leaves it to the grantor.
    pub grant_rating_budget_required: bool,
    /// Whether fees can be paid in allowance units, so a FEE budget may
    /// name asset zero (P34 §6.4).
    pub allowance_units: bool,
    /// Whether IDENTITY_CREATE may adopt a 6529.io profile by `legacyId`
    /// (identity variant I-0R).
    pub legacy_adoption: bool,
    /// The largest transfer: the asset's cap, 2.1e28 base units (D14).
    pub max_amount: u128,
    /// The operations an address account signs, with principal zero
    /// (CHAIN-SPEC 1.3, header field 2): rule version 1's BALANCE_TRANSFER
    /// alone. A principal-zero transaction of any other operation fails
    /// 0x020C naming header field 2.
    pub principal_zero_ops: Vec<u16>,
    /// Of those, the ones whose principal is always zero: a non-zero
    /// principal fails 0x020C naming header field 2. Rule version 1's
    /// BALANCE_TRANSFER, since no principal exists.
    pub principal_zero_only_ops: Vec<u16>,
    /// Of the AI row's operations (`ai::OPS`), the ones a later row has
    /// opened to 1.29's wallet signers: entry 0 of key type 5 or 6 where
    /// the rule set lists them, and co-signers. The rest take key type 1
    /// alone and one signature at step 5, whatever the wallet's policy
    /// (1.17; `ai::one_wallet_key`). Empty in every rule set before such a
    /// row: a row lifts the rule only by adding to it.
    pub wallet_signer_ops: Vec<u16>,
    /// BALANCE_TRANSFER's recipient kinds (1 PRINCIPAL, 2 ADDRESS): rule
    /// version 1's 2 alone; another fails 0x010A naming field 3.
    pub transfer_recipient_kinds: Vec<u8>,
    /// Whether a BALANCE_TRANSFER may carry a memo. Rule version 1's may
    /// not: one fails 0x010D naming field 5, since it has no way to deliver
    /// the document a memo commits to.
    pub transfer_memo: bool,
    /// Whether a credit to an address that has not signed on the chain
    /// pends until the address claims it (CHAIN-SPEC 1.10). Rule version
    /// 1's do not: a transfer credits `Balance[ADDRESS b]` at once, and its
    /// admission counts the recipient's new state instead, 564 bytes, as
    /// PENDING_CLAIM's does (5.4).
    pub pending_credits: bool,
    /// Whether the identity extras' rules run (`identity_extras::open`
    /// sets it, proposed for rule version 10): DELEGATION_SET holds a record
    /// to a term, a 997 to a wallet of the identity (0x2123, 0x2124), and
    /// HANDLE_CLAIM lets an identity take back a handle it released before
    /// the cooldown ends. Off in every rule version before, which keep
    /// their meaning.
    pub identity_extras: bool,
    /// Whether holder kind 5 is open: money held at an object's id (an
    /// escrow's or a fee allowance's held balance, a merge's reserve),
    /// which only chain-exec's `held_money` moves. A record of a reserved
    /// kind is invalid until a rule version opens it (CHAIN-SPEC 1.6): no
    /// row before the one whose definition calls `held_money::open` and not
    /// rule set L.
    pub held_money: bool,
    /// Whether the rule set delays large payments (P61, rule version 17,
    /// `holds::open`): PAYMENT_HOLD open, and every rule of the section in
    /// force (`payments_held`). Row 17's define sets it; no row before it
    /// and not rule set L.
    pub payment_holds: bool,
    /// Whether a transaction that finds a wallet's own rules where it reads
    /// an account's policy is refused (`fail_closed`): the row that opens
    /// it sets it (`fail_closed::open`).
    pub fail_closed: bool,
    /// Whether a merge's step 8 refuses a later entry, role 2 or 5, whose
    /// address is entry 0's own key (`merge_key_once`): no row before the
    /// one whose definition calls `merge_key_once::open` and not rule set L.
    pub merge_key_once: bool,
    /// Whether ESCROW_CREATE takes template 2, DECISION_PRIZE (P61 "Escrow:
    /// rule version 11"). A rule set that opens escrow without it refuses
    /// template 2 at step 6 with 0x010A, field 1: defined, not enabled.
    pub escrow_prize: bool,
    /// Whether the rule set holds transfers from addresses (P61 "Held
    /// transfers from addresses: rule version 11"): a BALANCE_TRANSFER from
    /// an address account to an address with no Receivable waits for the
    /// address's PENDING_CLAIM, and returns to the sender's address at
    /// expiry; Pending's sender is an address word. Set by
    /// `held_transfers::open`, with `pending_credits`. Rule set L's pending
    /// credits keep principals as senders (1.10).
    pub held_transfers: bool,
    /// Whether the identity control rule runs (`control_rule`): the
    /// identity control row's definition sets it (`control::open`).
    pub control_rule: bool,
    /// Whether the proxy TDH operations take their own classes
    /// (`ptdh_classes`): no row before the one whose definition calls
    /// `ptdh_classes::open` and not rule set L.
    pub ptdh_classes: bool,
    /// Whether a wallet's own rules record that can't be read refuses
    /// that wallet's transaction instead of stopping the block. Set by
    /// `wallet_record::open`; without it, rule versions 9 to 11 read
    /// `AccountPolicy[ADDRESS W]` as they shipped (`wallet_record`). It
    /// also gates step 9's cancel rule for a wallet's signers
    /// (`wallet_rules::judge`).
    pub wallet_record_strict: bool,
    /// Whether fee mode 2 refuses a sponsor whose wallet has rules (P61
    /// 1.34): step 9 refuses a mode-2 transaction whose
    /// sponsor's address has an `AccountPolicy`, 0x0306 naming header field
    /// 12, so such a wallet sponsors through an allowance alone (fee mode 1,
    /// under its rules). No row before the one whose definition calls
    /// `sponsor::open_mode2_no_rules` and not rule set L.
    pub mode2_no_rules: bool,
    /// Whether an amount-0 VOTE_SET is admitted without the walk (P61
    /// 1.16, 5.4; `vote_take_back`, proposed for rule version 12): step
    /// 9's bound drops the walk term for it, since such a vote never
    /// walks. Off in every rule version before and in rule set L, which
    /// keep their bounds.
    pub vote_take_back: bool,
    /// Whether a policy's DELAY waits at most `maxProposalDelayHours`
    /// (`delay_cap`): the payment wait cap's definition sets it
    /// (`delay_cap::open`).
    pub delay_cap: bool,
    /// Whether a helper key never counts for a member wallet on a shared
    /// account's operation (`member_helpers`): no row before the one whose
    /// definition calls `member_helpers::open` and not rule set L.
    pub helpers_never_count: bool,
    /// Whether a shared account's POLICY_CANCEL that counts a member through
    /// its STOP rule needs a change of its kind waiting (`shared_cancels`):
    /// no row before the one whose definition calls `shared_cancels::open`
    /// and not rule set L.
    pub shared_cancels_wait: bool,
    /// Whether the daily settle's start writes only its walk's own records
    /// and the award marks go by the marks' clean-up (P61 7.5, "The start
    /// from rule version 13"): the row that opens it sets it
    /// (`settle_start::open`).
    pub settle_start_bounded: bool,
    /// The handle corrections' definition flag (P61 "Handle corrections:
    /// rule version 13"): the row that opens them sets it
    /// (`handle_fix::open`) and registers handleFixFileHash. The key is
    /// their gate (`handle_fix`'s doc); the flag names the row's feature in
    /// its definition's digest.
    pub handle_fixes: bool,
    /// Whether IDENTITY_EXIT's and the keyed IDENTITY_MERGE's admission
    /// count the validator seat's reads (`seat_admission`, proposed for
    /// rule version 14): the row's definition sets it
    /// (`seat_admission::open`); `seat_unbind_admission()` reads it where
    /// the seat runs.
    pub seat_unbind_admission: bool,
    /// Whether a merged identity's heir acts for it (the catalogue's rule
    /// M, NF1's rule N-M): a principal acts for a stored identity that is
    /// itself or in its `mergedFrom`, and an address bound to it counts as
    /// a creator's or the controller's where a stored creator or controller
    /// is in that list. Rule version 14's `market::open` sets it; rows 12
    /// and 13 keep a merged identity's places as they stand.
    pub heirs: bool,
    /// Whether shared account rule changes by proposal and member approvals
    /// run (`proposal_actions`, rule version 15, proposed): the row's
    /// definition sets it (`proposal_actions::open`), with the three forms
    /// it opens.
    pub proposal_actions: bool,
    /// Whether the rule set runs founder-run champions (P61 "Founder-run
    /// champions: rule version 17"): CHAMPION_CREATE,
    /// STORE_ROOT_SET and CHAMPION_UPDATE, the champion's Principal at
    /// schemaVersion 2, and step 9's freeze, pause and daily cap. The row
    /// that opens them sets it (`champions::open`), row 17 first.
    pub champions: bool,
    /// Whether the definition opens co-signing through a wallet's own rules
    /// (P61 "Co-signing through a wallet's own rules: rule version 17"):
    /// role 8 WALLET_COSIGNER, step 9's signer check for a shared account
    /// and an identity with a policy through their members' own rules,
    /// CoSpend, and the two lifted 0x2212 refusals; and the take-back that
    /// sticks. Set by `cosign::open`, row 17's define first; read through
    /// `Rules::wallet_cosign_open`. No row before it and not rule set L.
    pub wallet_cosign: bool,
    /// Row 19 first sets this flag and registers CHAMPION_RELEASE and
    /// CHAMPION_LIST. See `Rules::champion_keys` for the second condition.
    pub champion_keys: bool,
    /// Whether no read of an Escrow that doesn't decode stops the chain
    /// (`escrow_record`, P61 1.29 "An Escrow that can't be read", 1.33,
    /// from rule version 18): step 9's read for a wallet's class of the
    /// Escrow an ESCROW_FUND, ESCROW_REFUND or ESCROW_CANCEL names refuses
    /// the transaction 0x0219, free, and the block goes on; the four escrow
    /// handlers' first check fails 0x1002, field 1, charged; ESCROW_END
    /// takes such an Escrow as its case 1 and writes nothing. Rule version
    /// 18's definition sets it (`escrow_record::open`); earlier rule
    /// versions stop the block on such a value, as they shipped, and so
    /// does rule set L.
    pub escrow_read_strict: bool,
    /// Whether the definition runs contract wallets' approvals read from
    /// Ethereum (P61 "6529 Approvals v2 on Ethereum: rule version 18",
    /// proposed): keyType 3, APPROVAL_PROVE and the one way to sign. Set
    /// by `approvals::open`; read through `Rules::eth_approvals`, which
    /// also holds the rule version to `approvals::RULE_VERSION`. Not rule
    /// set L.
    pub eth_approvals: bool,
    /// Whether the definition runs contract wallets' delegates (P61 "A
    /// contract wallet's delegate: rule version 19", proposed): keyType 24
    /// and the WalletDelegate record. Set by `wallet_delegates::open`;
    /// read through `Rules::wallet_delegates`, which also holds the rule
    /// version to `wallet_delegates::RULE_VERSION` and needs rule version
    /// 18's approvals. Not rule set L.
    pub wallet_delegates: bool,
    /// Whether 0x0D01 takes Amsterdam's 23-item headers beside Prague's 21
    /// (`eth_proof::AMSTERDAM_HEADER_ITEMS`). Read through
    /// `Rules::eth_header_items`. No row sets it yet. Not rule set L.
    pub amsterdam_headers: bool,
    /// Which rule set this is (CHAIN-SPEC appendix A): rule version 1's, or
    /// rule set L, the rule set that exists only in the vectors,
    /// registering 3.2's 22 [L] keys too (`params::registered_keys_l`), so
    /// entry 0 sets them and `faults` checks their rules. Read with
    /// `RuleSet::kind`. The compiler holds that no code outside chain-tx
    /// makes a `RuleSet` (its field is private): outside the tests, only
    /// `Rules::v1` and `Rules::with_later_ops` make one. A `RuleSet` can be
    /// copied, though, and this field is public, so code anywhere could
    /// copy one `Rules`' set into another (`Rules { rule_set:
    /// other.rule_set, ..x }`); tests/no_bare_prices.rs holds that no
    /// non-test code does: every non-test write of the field is in those
    /// two. A struct update (`Rules { x, ..base }`) keeps the base's.
    pub rule_set: RuleSet,
    /// Selected only by the test clock while replaying the predecessor.
    /// An ordinary schedule on the same synthetic network is still refused.
    #[cfg(feature = "test-clock")]
    pub action_prefix: bool,
    /// Present only on the final row of the optional panel calendar.
    #[cfg(feature = "test-clock")]
    pub model_panel: Option<crate::actions::model_panel::Panel>,
    /// Bound only to the first instrument row of a private test calendar.
    #[cfg(feature = "test-clock")]
    pub nft_limits: Option<crate::actions::nft_limits::Trial>,
    /// The price table the rule set prices at (5.4): its rule version's
    /// (`versions::Definition::prices`), rule set L's for rule set L.
    /// `Rules::prices`, chain-exec's `Prices::of` and its settle prices
    /// read it. Outside the tests only `Rules::with_later_ops` and
    /// `Rules::define` write it (tests/no_bare_prices.rs), so a rule set's
    /// prices are its rule version's.
    pub price_table: PriceTable,
    /// Not a rule value: the activation time of the first schedule entry
    /// whose rule set has the identity control rule (`control_rule`), 0
    /// before one. The schedule sets it at that entry and every later entry
    /// keeps it (`schedule::Tail::push`), as it keeps `version`. A one-wallet
    /// join bound before it is probationary from its day (the control rule).
    pub control_since_ms: u64,
    /// UTC time of the first scheduled entry that admits the new actions.
    /// Zero until that entry. Like control_since_ms, it comes from the schedule.
    pub actions_since_ms: u64,
    /// Recorded only by the private schedule builder. This keeps a fixture
    /// distinct from a first-chain rule set even if a test changes its ID.
    #[cfg(feature = "test-clock")]
    pub action_fixture: bool,
}

/// Which rule set a `Rules` is: its registered keys, the rules on them and
/// the features they gate follow from it (its prices follow from its
/// rule version's definition, `Rules::price_table`). Its fields are
/// private: only `Rules::v1` and `Rules::with_later_ops` make one outside
/// the tests (`RuleSet::for_tests`), and `Rules::with_later_ops_logs` for a
/// test schedule (`Schedule::new_l_logs`). The second field: a vector's
/// logs' registry on rule set L, as the reference's
/// `vectors_linear._registry`: bits 0 and 1 the keys of
/// rule version 3 (`params::KEYS_V3`, proposerWindowEpochs and vestRule) it
/// registers at rule version 3, and bit 2 rule version 4 known, as 3, for a
/// log's switch. 0 in every rule set a chain or a table runs, so rule set
/// L's registry is `params::registered_keys_l`'s: only
/// `with_later_ops_logs` sets it, and it, its reader and the registry they
/// give are built under `cfg(test)` or test-clock alone. On the first
/// chain's rule set it is 0 too, but for the handle limits over row 7
/// (`Rules::handles_preview`, `HANDLES_OVER_ROW_7`), P65's own rule set
/// (`Rules::ptdh_over_row_7`, `PTDH_OVER_ROW_7`), the pTDH row over row 8
/// (`Rules::ptdh_preview`, `PTDH_OVER_ROW_8`) and the AI row over row 9
/// (`Rules::ai_preview`, `AI_OVER_ROW_9`), test-only as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleSet(RuleSetKind, u8);

/// A rule set's kind, to read and match: which registry it reads (the first
/// chain's or rule set L's) and how its schedules are checked. Prices are
/// the rule version's definition's (`PriceTable`), not the kind's. Not
/// `#[non_exhaustive]`: a match on it in another crate names every kind, so
/// a rule set added here fails to compile at each place that maps a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleSetKind {
    /// Rule version 1's: the chain's.
    V1,
    /// Rule set L: the vectors' rule set for [L] text (3.3: vector-only).
    L,
}

/// A price table (5.4), which a rule version's definition names
/// (`versions::Definition::prices`): what `Rules::prices`, chain-exec's
/// `Prices::of` and the settle's prices pick by. Not `#[non_exhaustive]`:
/// each place that maps a table to its prices matches every table with no
/// wildcard, so a table added here fails to compile there until it is
/// mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriceTable {
    /// Rule version 1's, at 5.4's cold read price: rule versions 1 to 4
    /// and the switch.
    V1,
    /// Rule set L's, the 9 November prices (appendix A).
    L,
    /// Rule version 6's (1.14, 5.4): rule version 1's, with each operation
    /// row 6 opens re-derived at the cold read price (the reference's
    /// prices.py `V6_OP_WORK`), a wallet a cap or an anchor's move reads at
    /// the read price (`V6_PER_WALLET`), and its system steps' prices: the
    /// queue's items, the rating scan and the import's unit.
    W1,
}

impl RuleSetKind {
    /// The price table of this kind's first rule set: rule version 1's
    /// for `V1`, rule set L's for `L`. For the tests' `Prices::table`,
    /// which name a table by a rule set's kind; built only under
    /// `cfg(test)` or test-clock, so no production path prices by a rule
    /// set's kind.
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub const fn price_table(self) -> PriceTable {
        match self {
            RuleSetKind::V1 => PriceTable::V1,
            RuleSetKind::L => PriceTable::L,
        }
    }
}

impl RuleSet {
    pub fn kind(&self) -> RuleSetKind {
        self.0
    }

    /// A vector's logs' registry on rule set L (the type's doc): 0 but for
    /// `Rules::with_later_ops_logs`, and on the first chain's rule set for
    /// the handle limits over row 7 (`HANDLES_OVER_ROW_7`), P65's own rule
    /// set (`PTDH_OVER_ROW_7`), the pTDH row over row 8 (`PTDH_OVER_ROW_8`),
    /// the AI row over row 9 (`AI_OVER_ROW_9`) and, in this crate's tests,
    /// the handle corrections' stand-in registry (`HANDLE_FIXES_AT_11`).
    #[cfg(any(test, feature = "test-clock"))]
    pub(crate) fn log_keys(&self) -> u8 {
        self.1
    }

    /// Whether this is rule set L.
    pub fn is_l(&self) -> bool {
        match self.0 {
            RuleSetKind::V1 => false,
            RuleSetKind::L => true,
        }
    }

    /// A rule set of `kind`, for tests that move a rule set's values onto
    /// the other's. Built only under `cfg(test)` or the `test-clock`
    /// feature, which dev-dependencies and one tool, chain-fuzz, turn on;
    /// no release package reaches chain-fuzz, and CI's normal build leaves
    /// it out (`cargo check --workspace --exclude chain-fuzz`).
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn for_tests(kind: RuleSetKind) -> RuleSet {
        RuleSet(kind, 0)
    }
}

/// 3.2's system work on the worst day (`Rules::worst_system_day`, the network
/// draft C): the settle, the class-S raise and 8.1's lapse sweep, which must
/// end within it, the raise's unit, and the roster scan's day, which the
/// rule leaves out, as it leaves out 7.5's best-effort walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemDay {
    pub settle: u128,
    pub raise: u128,
    pub sweep: u128,
    pub raise_unit: RaiseUnit,
    pub scan_outside_the_rule: u128,
}

/// 7.5's walk at its worst, a seat of the roster (`Rules::seat_walk`): the
/// work under key churn and under account churn, and the seat's, the
/// larger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatWalk {
    pub key_churn: u64,
    pub account_churn: u64,
    pub seat: u64,
}

/// A class-S raise unit at its worst (8.5): the accounts it names, its
/// reads and writes, and its work at rule version 1's read price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaiseUnit {
    pub accounts: u64,
    pub reads: u64,
    pub writes: u64,
    pub work: u64,
}

/// 8.3's bound on a block's system writes, by part (`Rules::system_commit_records`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemCommit {
    pub chunked: u64,
    pub raise: u64,
    pub scan: u64,
    pub sweep: u64,
    pub off_roster: u64,
    pub renewal_marks: u64,
    pub shared: u64,
    /// Rule version 6's parts (1.14), 0 where the rule set doesn't hold
    /// importRecordsPerBlock: the rating scan's reductions, the queue's
    /// items, the day's membership record and its deletion of day N - 7's,
    /// and the import's `importRecordsPerBlock`. From rule version 10, where
    /// the rule set runs the MERGE_WORK step, the queue's is its own rule
    /// (`queue_part`): 676 at rule version 10's budget.
    pub rating_scan: u64,
    pub queue: u64,
    pub membership_day: u64,
    pub import: u64,
    /// And, under importRecordsPerBlock alone (rule version 5 as rc.25
    /// ships it counts none; P61 3.2 at the reference),
    /// rule version 5's attestation clean-up (8.10), which writes inside
    /// RU: its first unit and the units of 4 reads and 4 writes the budget
    /// holds, 4 records each, and a pair's end, 3.
    pub attest_clean_up: u64,
    /// And, under the pTDH row (P65 8, 12; P61 1.38), the grant scan's and
    /// the grant settle's parts, each the most records its step writes in
    /// a block under its own rule (`work::ptdh::exact_parts`): 567 + 566 at
    /// rule version 10's budget. Its rating scan's part, by the same rule,
    /// is `rating_scan`'s: 400 there.
    pub ptdh: u64,
    /// And, where the rule set has waves (registers wavesImportFileHash,
    /// 0x0660), the vote scan's part (1.16): its first unit and the units
    /// the budget holds at its densest, a cut to 0 (8 records; 7 reads and
    /// 5,000 compute), and 3 shared: 523 at row 7 (the reference's
    /// `decisions.commit_part`).
    pub vote_scan: u64,
    /// And, where the rule set runs the validator seat (rule version 12),
    /// the fence cursor's chunk: `FENCE_CHUNK_WRITES` entries
    /// and the cursor's own record (the reference's `fenceCursor`).
    pub fence_cursor: u64,
    /// And, where the rule set runs the MERGE_WORK step
    /// (`merges::runs_step`, rule version 10's row), its worst block (P61
    /// 1.32; `merges::commit::part`): 401 at rule version 10's budget.
    pub merge_work: u64,
    /// And, from rule version 12 (`NO_RU_WRITES_FROM`), the writes the
    /// system steps make at no RU, each at its most in one block
    /// (`NO_RU_WRITES`, 16; P61 3.2, the reference's `noRuWrites` at
    /// the reference). 0 before it.
    pub no_ru_writes: u64,
    /// From rule version 13 (`commit_joint::JOINT_FROM`) the rule counts
    /// the steps that share the system budget together
    /// (`commit_joint::joint_commit_records`): each budget-drawing step's
    /// first unit (`free`), the most records the steps' other units write
    /// within the one budget (`fill`), and the opening block's two
    /// slot-processing records at rule version 13 (`opening`). Its shared
    /// records are `shared`, its writes at no RU `no_ru_writes`, and its
    /// separate parts `sweep`, `renewal_marks`, `membership_day`, `import`
    /// and `fence_cursor`; every other part is 0 there. All three are 0
    /// before rule version 13.
    pub free: u64,
    pub fill: u64,
    pub opening: u64,
}

/// The rule version from which 3.2's commit rule counts the writes the
/// system steps make at no RU (`NO_RU_WRITES`): rule version 12 and every
/// rule version after it, whatever else the rule set runs, so rows 1 to 11
/// count none (P61 3.2; the reference's `schedule.NO_RU_WRITES_FROM`,
/// the reference).
pub const NO_RU_WRITES_FROM: u32 = 12;

/// 3.2's writes at no RU from rule version 12, which the commit rule's
/// other parts leave out, each at its most in one block, by the
/// reference's name, with its records (P61 3.2; the reference's
/// `schedule.NO_RU_WRITES`):
/// - the rating scan's RatingScan, written in each block the scan steps: 1;
/// - TdhHistory, the binding pass's deletion of a day and the daily apply's
///   write of day N: 2;
/// - the fault day that ends at the top of a block's raise, before its
///   first unit: 1;
/// - the day's membership records after a gap, the last 7 days written and
///   the 7 before them deleted, 14, of which the membership part
///   (`SystemCommit::membership_day`) counts 2: 12.
///
/// 16 in all (`SystemCommit::no_ru_writes`).
pub const NO_RU_WRITES: [(&str, u64); 4] =
    [("ratingScan", 1), ("tdhHistory", 2), ("faultDayBeforeFirstUnit", 1), ("membershipAfterGap", 14 - 2)];

/// The rule version from which 3.2's commit rule counts the queue's part
/// by the queue's own rule (`queue_part`), where the rule set runs the
/// MERGE_WORK step: rule version 10, and every rule version after it, each
/// over the item kinds that run under it (`queue_kinds`; the reference's
/// `schedule.system_commit_records` and `queue_part` in
/// draft D, its draft E for the queue). Before it, 1.14's count.
pub const QUEUE_OWN_RULE_VERSION: u32 = 10;

/// The rule version whose row adds `row11_queue_kinds` to the queue.
pub const ROW11_QUEUE_RULE_VERSION: u32 = 11;

/// The queue item kinds rule version 11 adds (P61 1.33 to 1.35, 1.40; the
/// reference's `schedule.queue_kinds`), as (the
/// operation and its family, its price from the system budget at a present
/// read's `read` and an absent read's `absent`, the most records it
/// writes), each price as the spec words it:
/// - ESCROW_END of class 1 (escrows, 1.33): 5,000 of compute, 2 reads and
///   a credit's 3, 23,500 RU; 8 records, a refund to a `refundTo` with no
///   number yet;
/// - ESCROW_END of class 2: 5,000, 3 reads, 16 winners' 2 reads and credit
///   each and `refundTo`'s credit, 86 reads, 323,200 RU; 56 records;
/// - PENDING_EXPIRE (held transfers, 1.35): 7 reads and 2 absent ones at
///   their worst, and 5,000, 35,700 RU; 7 records;
/// - SPONSOR_END (fee sponsors, 1.34): 5,000, 2 reads, a credit's 3 and 8
///   SponsorUse reads, 53,100 RU; 13 records;
/// - CONTROL_DUE (the control rule, 1.40): 52 reads, 32 wallet records at
///   5.4's read of their 4,020 bytes (`CONTROL_WALLET_RECORD`) and 5,000,
///   376,600 RU; 14 records, its bucket's record included.
///
/// Those families' code is not in this release: rule version 11's
/// composition replaces each figure here with its family's own constant or
/// price function as the family lands, and a test then holds the two
/// equal.
pub fn row11_queue_kinds(read: u64, absent: u64) -> [(&'static str, crate::work::ptdh::Item); 5] {
    use crate::work::ptdh::Item;
    let credit = 3 * read;
    [
        ("ESCROW_END class 1", Item { price: 5_000 + 2 * read + credit, records: 8 }),
        ("ESCROW_END class 2", Item { price: 5_000 + 3 * read + 16 * (2 * read + credit) + credit, records: 56 }),
        ("PENDING_EXPIRE", Item { price: 7 * read + 2 * absent + 5_000, records: 7 }),
        ("SPONSOR_END", Item { price: 5_000 + 2 * read + credit + 8 * read, records: 13 }),
        ("CONTROL_DUE", Item { price: 52 * read + 32 * CONTROL_WALLET_RECORD + 5_000, records: 14 }),
    ]
}

/// 5.4's present read of a wallet's AccountPolicy at its 4,020 bytes, rule
/// version 1's size step, which CONTROL_DUE reads 32 of (1.40; the
/// reference's `prices.read_ru_of_size(4_020)`).
pub const CONTROL_WALLET_RECORD: u64 = 5_600;

/// The queue's item kinds that run under a rule set of rule version
/// `version`, 10 or later (3.2; the reference's `schedule.queue_kinds`),
/// at `p`, each its price from the system budget and the most records it
/// writes, counted as 3.2 counts them (its own writes and deletions, its
/// QueueItem's deletion and its bucket's record, and an item it queues):
/// - HANDLE_COOLDOWN_END (1.39): under the identity extras
///   (`Rules::identity_extras`) its Handle and its holder's HandleTakeBack
///   read, 12,400 RU, and 4 records; without them 1.14's 8,700 RU and 3
///   (no table row runs rule version 10 without the extras);
/// - a poll's close (OCCURRENCE, 1.16; `Prices::poll_close`), 14,800 RU
///   and 5 records: PollCount, the Poll and its Result;
/// - GRANT_END (1.14), 75,300 RU and 21 records, which stands for
///   NAMESPACE_CLEANUP at the same price too;
/// - PROPOSAL_END (1.36): the Proposal, its three ProposalCounts, Queue
///   and QueueBucket read and 5,000 of compute, 27,200 RU, and 7 records
///   with the PROPOSAL_PURGE it queues;
/// - PROPOSAL_PURGE of n approvers, 1 to 16: the Proposal, Queue and
///   QueueBucket read and 5,000, and for each approver its ApprovalAt and
///   two Approval records read and 3,000, 16,100 + 14,100n RU; 3n + 3
///   records, and at 16 one more, a purge of 16 queuing itself again;
/// - and from rule version 11 `row11_queue_kinds`.
///
/// KEEP_DUE never runs (1.32).
pub fn queue_kinds(p: &crate::work::Prices, version: u32, extras: bool) -> Vec<crate::work::ptdh::Item> {
    use crate::work::ptdh::Item;
    use crate::work::{PROPOSAL_ITEM_WORK, PURGE_PER_APPROVER};
    let cooldown = match extras {
        true => Item { price: p.v6_handle_cooldown_end() + p.read(), records: 4 },
        false => Item { price: p.v6_handle_cooldown_end(), records: 3 },
    };
    let mut kinds = vec![
        cooldown,
        Item { price: p.poll_close(), records: 5 },
        Item { price: p.v6_grant_end(), records: 21 },
        Item { price: 6 * p.read() + PROPOSAL_ITEM_WORK, records: 7 },
    ];
    let (purge, approver) = (3 * p.read() + PROPOSAL_ITEM_WORK, 3 * p.read() + PURGE_PER_APPROVER);
    for n in 1..=16 {
        kinds.push(Item { price: purge + n * approver, records: 3 * n + 3 + u64::from(n == 16) });
    }
    if version >= ROW11_QUEUE_RULE_VERSION {
        kinds.extend(row11_queue_kinds(p.read(), p.absent()).map(|(_, k)| k));
    }
    kinds
}

/// The most budget `most_queue_records` searches exactly (100,000,000 RU,
/// 50 times rule version 10's); past it, the densest kind's rate, more
/// records, never fewer, so a rule set's check stays bounded. Being more,
/// it can refuse an unusual rule set the reference's exact search accepts;
/// no row of the table comes near it.
pub const QUEUE_SEARCHED_BUDGET_MAX: u64 = 100_000_000;

/// The most records one block's run of the queue writes in its items (4.4;
/// the reference's `schedule.most_queue_records`): the first item always
/// runs; after it the run stops before an item that would take it past the
/// block's system budget `budget`, or once `cap` items have run
/// (systemChunkItems). So a run is one item of any kind, or any mix of
/// `kinds`, each as often as it likes, whose prices sum to at most the
/// budget and whose count is at most the cap. Exact, by the least price of
/// a mix that writes at least r records, for r = 1, 2, ... until it passes
/// the budget; where the cap is below the items the budget holds, by the
/// least price of a mix of at most k items, for k = 1 to the cap, over the
/// same r, since the cap only lowers the most (left out, more records,
/// where that search would pass `CAP_SEARCH_MAX` steps).
pub fn most_queue_records(kinds: &[crate::work::ptdh::Item], budget: u64, cap: u64) -> u64 {
    let kinds: Vec<(u64, usize)> =
        kinds.iter().filter(|k| k.records > 0).map(|k| (k.price.max(1), k.records as usize)).collect();
    let one = kinds.iter().map(|&(_, n)| n as u64).max().unwrap_or(0);
    let cheapest = kinds.iter().map(|&(p, _)| p).min().unwrap_or(1);
    if budget > QUEUE_SEARCHED_BUDGET_MAX {
        let rate = kinds.iter().map(|&(p, n)| u128::from(budget) * n as u128 / u128::from(p)).max().unwrap_or(0);
        return one.max(u64::try_from(rate).unwrap_or(u64::MAX));
    }
    // least[r]: the least price of a mix that writes at least r records.
    let mut least: Vec<u64> = vec![0];
    loop {
        let r = least.len();
        let next = kinds.iter().map(|&(p, n)| least[r.saturating_sub(n)].saturating_add(p)).min();
        match next.filter(|price| *price <= budget) {
            Some(price) => least.push(price),
            None => break,
        }
    }
    let mut most = least.len() - 1;
    let steps = u128::from(cap) * least.len() as u128 * kinds.len() as u128;
    if cap < budget / cheapest && steps <= CAP_SEARCH_MAX {
        // Of at most k items: k - 1 items, or k - 1 and one more; budget + 1
        // stands for none within the budget.
        let mut within = vec![budget.saturating_add(1); least.len()];
        within[0] = 0;
        for _ in 0..cap {
            let mut more = within.clone();
            for &(p, n) in &kinds {
                for (r, m) in more.iter_mut().enumerate() {
                    let from = if r >= n { within[r - n] } else { 0 };
                    *m = (*m).min(from.saturating_add(p));
                }
            }
            if more == within {
                break;
            }
            within = more;
        }
        most = within.iter().rposition(|&price| price <= budget).unwrap_or(0);
    }
    one.max(most as u64)
}

/// The most steps `most_queue_records`' item-cap search takes (records x
/// kinds x cap; under 3,000,000 at rule version 10's budget and any cap);
/// past it the cap is left out, more records, never fewer. Being more, it
/// can refuse an unusual rule set the reference accepts (30,000,000 RU at
/// a cap of 300, say); no row of the table comes near it.
pub const CAP_SEARCH_MAX: u128 = 20_000_000;

/// 3.2's queue part from rule version 10 (the reference's
/// `schedule.queue_part_of`): the most records a run writes
/// (`most_queue_records` over `queue_kinds`), the queue's head record once
/// a run, and one record more where `systemChunkItems` items can run,
/// the budget holding that many of the cheapest kind: a run that stops at
/// its item cap rather than its budget leaves its last finished bucket for
/// the next block's run to delete. At 2,000,000 RU and rule version 10, 135
/// poll closes and the head record, 676; at 2,100,000, 141 closes and a
/// HANDLE_COOLDOWN_END, 710, where closes alone write 706; from rule
/// version 11, 85 ESCROW_END items of class 1 and the head record, 681.
fn queue_part(p: &crate::work::Prices, budget: u64, cap: u64, version: u32, extras: bool) -> u64 {
    let kinds = queue_kinds(p, version, extras);
    let cheapest = kinds.iter().map(|k| k.price).min().unwrap_or(1).max(1);
    let left = u64::from(cap <= (budget / cheapest).max(1));
    most_queue_records(&kinds, budget, cap) + 1 + left
}

/// The most records one unit of each system step writes (3.2, 8.3,
/// the reference): a settle unit's 13 (an account that has left: its
/// own Bucket when it had none, its place left with the list's three
/// ranges kept, and its off-roster place; a key bucket's fold into its own
/// bucket writes 9), the deletion's 3, the roster scan's 2, and 7.5's
/// best-effort walk's: a removal's 6 (two places moved, the last place's
/// two records deleted) and a unit that settles, 8 at most; and a block's
/// shared records, 11.
pub const UNIT_WRITES_SETTLE: u64 = 13;
pub const UNIT_WRITES_DELETION: u64 = 3;
pub const UNIT_WRITES_SCAN: u64 = 2;
pub const UNIT_WRITES_OFF_ROSTER_REMOVAL: u64 = 6;
pub const UNIT_WRITES_OFF_ROSTER_SETTLE: u64 = 8;
pub const BLOCK_SHARED_WRITES: u64 = 6 + 1 + 2 + 2;
/// The bench's upper commit cost of a record, new, rewritten or deleted
/// (5.4, 8.3): the 64M-record write at the write calibration, 14,291 ns,
/// rounded up to 0.1 us, 14,300 ns (the reference's
/// `prices.COMMIT_NS_MAX`). In ns, so 3.2's commit rule
/// stays in integers. And the share of the vote deadline a block's system
/// commit may take, 2%.
pub const COMMIT_NS_MAX: u64 = 14_300;
pub const COMMIT_SHARE_BPS: u16 = 200;
/// The list indices a LapseBits record marks (8.1, draft F).
pub const LAPSE_CHUNK: u64 = 32_000;
/// 7.4's closed form over two days or more, a flat compute in RU, the same
/// in both rule sets (the reference's `settle.WORK_CLOSED_FORM`): a
/// rejoin's own bucket pays its pending days by it (7.5, `seat_walk`).
const CLOSED_FORM: u64 = 1_500;
/// 7.4 under vestRule 2 (rule version 3, D181; the draft rules lines
/// 47068-47086), beside VestEntries' read
/// (`work::Prices::vest_read`): its compute on a unit's first day, 500
/// (`settle.WORK_VEST_COMPUTE`), and a run of days' flat compute, the linear
/// range's 1,500 (`settle.WORK_LINEAR_RANGE`), in place of the closed form,
/// each the same in both rule sets.
pub const VEST_COMPUTE: u64 = 500;
pub const LINEAR_RANGE: u64 = 1_500;

/// The most recipients `maxPayoutRecipients` may allow (CHAIN-SPEC 3.2):
/// a PayoutRoute value with `current` and `next` both full is then 4 + 2 x
/// (4 + 35 x 58) + 4 = 4,076 bytes, and 59 would make 4,146, over 4.1's
/// 4,096.
pub const MAX_ROUTE_RECIPIENTS: usize = 58;

/// One day in ms.
pub const DAY_MS: u64 = 86_400_000;

/// The least `maxTxWork` a valid rule set has (CHAIN-SPEC 3.2, 5.4), so
/// the worst legitimate transactions fit: a PROPOSAL_APPROVE of 48 counted
/// approvals from a submitter with a policy, 5,723,328 RU; a POLICY_SET by
/// 16 signers; a PROPOSAL_EXECUTE of 256 reads with its action (vector
/// `worstFits`).
pub const MIN_MAX_TX_WORK: u64 = 5_800_000;

/// What every Block v1 with transactions has besides its items (2.4): the
/// wrapper (4), the signed header (468), the body header (8), the CONTEXT
/// section (138) and TXS's section header (6).
pub const BLOCK_FIXED_BYTES: u64 = 624;

/// The longest `pendingExpiryMs`, `recoveryDelayMs` and `policyDelayMs`:
/// 365 days.
pub const MAX_DELAY_MS: u64 = 365 * DAY_MS;

/// One hour in ms: the least `minGapMs` (1.16).
pub const HOUR_MS: u64 = 3_600_000;

/// The longest `maxTimeLockMs`, 30 days (1.16).
pub const MAX_TIME_LOCK_MS: u64 = 30 * DAY_MS;

/// The most `maxGapMs` may be, 2^53 - 1 (3.2's [7] rule, P61 draft G): a
/// time plus a gap stays far inside uint64, and exact where a client holds
/// it as a double.
pub const MAX_GAP_MS: u64 = (1 << 53) - 1;

/// The least `maxTxWork` a rule set holding the [7] keys has (3.2, 5.4):
/// the worst VOTE_SET of waves, groups and decisions, a session key with a
/// policy that walks and releases 256 votes, makes a first vote and
/// approves its entry (vector `voteWalk`, 5,824,164), and the worst
/// SETTLEMENT_REQUEST, 27 entries from a principal with a policy at 16 live
/// pauses (`rv7Prices`, 5,865,614), fit. The pTDH row shares it (P65 11).
pub const ROW7_MIN_MAX_TX_WORK: u64 = 5_870_000;

/// And at any `stateRuPerByte` s (P61 3.2, 5.4): that SETTLEMENT_REQUEST,
/// 27 entries at 16 live pauses with a policy read, costs 5,790,164 +
/// 1,509 x s, above the worst VOTE_SET's 5,760,164 + 1,280 x s at every s;
/// so the [7] keys' floor is the larger of 5,870,000 and that
/// (`Rules::row7_min_max_tx_work`).
pub const ROW7_MIN_TX_WORK_BASE: u64 = 5_790_164;
pub const ROW7_MIN_TX_WORK_PER_STATE_RU: u64 = 1_509;

/// What a wallet with its own policy that signs alone with a passkey adds
/// to a transaction's work from rule version 9 (5.4): a keyType 6
/// signature's sigWork above keyType 1's, 135,000 - 90,000 = 45,000, and
/// step 8's read of the wallet's AccountPolicy at its most
/// (`wallet_rules::WALLET_POLICY_READ_MAX`), 12 x 4,020 = 48,240: 93,240.
pub const PASSKEY_POLICY_WALLET_WORK: u64 =
    crate::work::WEBAUTHN_SIG_WORK - crate::work::SECP256K1_SIG_WORK + crate::wallet_rules::WALLET_POLICY_READ_MAX;

/// The least `maxTxWork` a rule set holding a key of row 11 has
/// (`params::KEYS_ROW11`; 3.2 [11], 5.4): row 7's worst SETTLEMENT_REQUEST,
/// 27 entries at 16 live pauses from a principal with a policy, costs
/// 5,790,164 plus 1,509 x stateRuPerByte (`ROW7_MIN_TX_WORK_BASE`); signed
/// by such a wallet (`PASSKEY_POLICY_WALLET_WORK`) it costs 5,883,404 plus
/// 1,509 x s, 5,958,854 at s = 50, rounded up to 5,960,000. The floor is
/// the larger of the two (`Rules::row11_min_max_tx_work`): at s = 50 the
/// flat 5,960,000, at s = 51, the most [11] allows
/// (`ROW11_MAX_STATE_RU_PER_BYTE`), the formula's 5,960,363.
///
/// The formula tracks SETTLEMENT_REQUEST and VOTE_SET at every s: the
/// waves row's worst VOTE_SET costs 5,853,404 plus 1,280 x s with such a
/// wallet, and the pTDH row's at 248 votes, 5,956,904 at s = 50, writes
/// fewer bytes. The other worst transactions, each signed by such a
/// wallet, are figures at s = 50: PTDH_GRANT's owner case at
/// maxGranteesPerTx, 20 grantees with R2's end day, 5,905,834;
/// PROPOSAL_APPROVE at 48 approvals,
/// 5,816,568; and the 16-signer identity POLICY_SET with passkeys,
/// 5,488,916. They grow faster than the formula, so [11] caps
/// stateRuPerByte at 51 (`ROW11_MAX_STATE_RU_PER_BYTE`), and a row that
/// raises stateRuPerByte redoes them. The floor is at least [7]'s at every
/// s, and replaces it from rule version 11; rule versions 1 to 10 keep
/// their floors.
pub const ROW11_MIN_MAX_TX_WORK: u64 = 5_960_000;
pub const ROW11_MIN_TX_WORK_BASE: u64 = ROW7_MIN_TX_WORK_BASE + PASSKEY_POLICY_WALLET_WORK;
const _: () = assert!(PASSKEY_POLICY_WALLET_WORK == 93_240 && ROW11_MIN_TX_WORK_BASE == 5_883_404);

/// The most `stateRuPerByte` a rule set holding a key of row 11 has (3.2
/// [11]): 51. PTDH_GRANT's owner case at 20 grantees with R2's end day,
/// PROPOSAL_APPROVE at 48 approvals and the 16-signer identity POLICY_SET
/// grow faster than the floor's 1,509 x s (27,271, 21,356 and 4,356 x s,
/// their state bytes), and would pass it from s = 53, 58 and 216. At s = 51
/// they cost 5,933,105,
/// 5,837,924 and 5,493,272, under the floor's 5,960,363. A row that raises
/// stateRuPerByte past 51 re-derives the floor in that same row; and 3.2
/// [11]'s class rule, text only with no check here, asks the same of a
/// later row that opens an operation growing faster than 1,509 x s, or
/// above the floor at s = 51: raise the floor or cap the operation in that
/// row.
pub const ROW11_MAX_STATE_RU_PER_BYTE: u32 = 51;

/// The least `maxTxWork` a rule set with the pTDH row and the [7] keys has
/// (P65 11): VOTE_SET's worst at 248 votes, 5,859,964 RU, with pTDH's 54
/// reads, fits (tests/ptdh_entry.rs). The waves row's floor is the same
/// (P61 3.2), so its worst SETTLEMENT_REQUEST, 5,865,614, fits both.
pub const PTDH_MIN_MAX_TX_WORK: u64 = 5_870_000;

/// The most `maxVotesPerVoter` a rule set with the pTDH row and the [7]
/// keys has (P65 11): 254 would fill `maxTxWork`'s 6,000,000, and 248
/// leaves the prices lane room. Open with `PTDH_MIN_MAX_TX_WORK`.
pub const PTDH_MAX_VOTES_PER_VOTER: u16 = 248;

/// Whether `maxTimeLockMs` fits 3.2's [7] rule (1.16; P61 draft G, the
/// reference's `row7_key_faults`): at most 30 days,
/// and `floor(30 days / slotMs) + 3` below 2^17, so a count's window holds
/// fewer than 2^17 of an entry's history records and a binary search over
/// them reads at most 17, and the history stays below the 2^24 its
/// searches are priced at. The window is tested at 30 days whatever
/// `maxTimeLockMs` is, since a decision keeps the time lock it was made
/// with, so no later entry can shorten `slotMs` under a live 30-day lock:
/// `slotMs` at least 19,776. A zero `slotMs` fails here and in its own
/// rule.
pub fn time_lock_fits(max_time_lock_ms: u64, slot_ms: u32) -> bool {
    let Some(slots) = MAX_TIME_LOCK_MS.checked_div(u64::from(slot_ms)) else {
        return false;
    };
    max_time_lock_ms <= MAX_TIME_LOCK_MS && slots + 3 < 1 << 17
}

/// The supply cap, 21e27 base units: the most a fee floor or
/// `payoutCreditFee` may be (3.2).
pub const SUPPLY_CAP: u128 = 21_000_000_000 * 10u128.pow(18);

/// The most fee resources a rule set has: header field 13 lists at most 8
/// (2.2).
pub const MAX_FEE_RESOURCES: usize = 8;

/// The largest tdhPendingDays (3.2, 8.10): the attestation window then
/// holds 8 days, the bound the clean-up of TdhKeyRoot is priced for (8
/// days of `maxRosterKeys` records).
pub const TDH_PENDING_DAYS_MAX: u16 = 7;

/// The largest tdhAttestKeysMax (3.2, 8.10, 5.4): an item's new keys, each
/// one read and one write, at most about 90 ms at 5.4's prices.
pub const TDH_ATTEST_KEYS_CAP: u16 = 4_096;

/// The rule version the vectors give the switch to $6529 (3.6): the next
/// after rule version 1, since the switch comes with whichever rule version
/// is next when it ships. It registers rule version 1's keys
/// (`params::registered_keys`) and runs 3.6; its operations are rule
/// version 1's.
pub const SWITCH_RULE_VERSION: u32 = 2;

/// Rule version 2 on the first chain (8.1,
/// the draft rules): rule version 1's keys, operations and
/// prices with 8.1's join rules, AUTH kinds 2 and 3 and AuthSource, which
/// run from it while the currency is $fake6529 (`Rules::grant_join_open`).
/// It registers no new key and keeps `minTxRuleVersion` 1.
pub const JOIN_RULE_VERSION: u32 = 2;

/// Rule version 3 (3.3): 8.2's proposer from keys that
/// vote (D180) and 7.4's linear vesting (D181). It registers rule version
/// 1's keys and `params::KEYS_V3`, proposerWindowEpochs and vestRule, and
/// keeps rule version 2's join rules. Its rules read those keys' values,
/// never this number.
pub const LIVENESS_RULE_VERSION: u32 = 3;

/// Rule version 4 (3.3, 8.2): the backup maker. It registers rule version
/// 3's keys and `params::KEYS_V4`, backupDelayMs, which its entry sets
/// (`schedule::RULE_V4_ENTRY`), and keeps the rules before it. Its rules
/// read that key's value (`Rules::backup_delay`), never this number.
pub const BACKUP_RULE_VERSION: u32 = 4;

/// Rule version 5 (3.3, 8.10; the one-chain design, 2.3): a TDH day
/// applies once the chain's own attestations pass the bar, in place of
/// each node's equality check. It registers rule version 4's keys and
/// `params::KEYS_V5`, tdhAgreeMode, tdhPendingDays, tdhAttestItemsMax,
/// tdhAttestKeysMax, tdhFloorNum and tdhFloorDen, which its entry sets
/// with tdhApplyFromMs 0 (`schedule::RULE_V5_ENTRY`). It opens SystemItem
/// kind 2, TDH_ATTEST. Every rule it adds is gated on this number or on
/// tdhAgreeMode, which rule versions 1 to 4 read as 0
/// (`Rules::tdh_agree_mode`), so blocks before it run as they did.
pub const TDH_AGREE_RULE_VERSION: u32 = 5;

/// The first chain's switch to $6529 (3.6): the rule version after the
/// last one before it, 6 now that rule version 5 is TDH agreement on the
/// chain (5 when rule version 4
/// became the backup maker; 6 from rc.25). It registers rule version 5's
/// keys, keeps the rules before it, vestRule (3.4 rule 6) and tdhAgreeMode
/// 1, and runs 3.6. Rules read it through `joint_version`; the switch is the entry
/// that changes currencyAsset (3.4 rule 6). The vectors give the switch
/// rule version 2 (`SWITCH_RULE_VERSION`) where no join rules come before
/// it, grantJoin's rule version 3 (`GRANT_JOIN_SWITCH_RULE_VERSION`), and
/// the linearVesting logs rule version 4
/// (`params::LOG_SWITCH_RULE_VERSION`). Transitional: no proof covers the
/// number. It is computed, the rule version after the last row of
/// `versions::FIRST_CHAIN` (3.6: "the next after the last one before
/// it"), so each rule version defined before the switch moves it by one.
pub const FIRST_CHAIN_SWITCH_RULE_VERSION: u32 = crate::versions::FIRST_CHAIN.len() as u32 + 1;

/// Rule version `v` as the rules that name row 19 or the first chain's
/// switch by number read it: 19 for row 19 and each row after it before
/// the switch, 20 for the switch (`FIRST_CHAIN_SWITCH_RULE_VERSION`), and
/// any other rule version as itself. While the switch is 20 it is `v`
/// itself. Each such rule compares a rule version (a rule set's, a
/// header's or minTxRuleVersion) with 19 or 20 through it, so a row added
/// after row 19 keeps row 19's rules and the switch keeps its own
/// (tests/joint_gates.rs scans for one that doesn't).
pub fn joint_version(v: u32) -> u32 {
    if v == FIRST_CHAIN_SWITCH_RULE_VERSION {
        20
    } else if (19..FIRST_CHAIN_SWITCH_RULE_VERSION).contains(&v) {
        19
    } else {
        v
    }
}

/// The rule version grantJoin's vectors give the switch (8.9): straight
/// after rule version 2's join rules, under rule set L, whose registry
/// knows rule versions 1 to 3 and registers no key of
/// `params::KEYS_V3` (appendix A). A parameter of the vectors, not a rule.
pub const GRANT_JOIN_SWITCH_RULE_VERSION: u32 = 3;

impl Rules {
    /// Rule set L for a test schedule's logs (`Schedule::new_l_logs`):
    /// `with_later_ops`, with the logs' registry `logs` (`RuleSet`'s doc:
    /// bits 0 and 1 the keys of `params::KEYS_V3` it registers at rule
    /// version 3, bit 2 rule version 4 known as 3), as the reference's
    /// linearVesting logs register vestRule (`vectors_linear._registry`,
    /// the reference). A vector's rule set only: no chain or table names
    /// it, and it is built under `cfg(test)` or test-clock alone.
    #[cfg(any(test, feature = "test-clock"))]
    pub(crate) fn with_later_ops_logs(network_id: B32, logs: u8) -> Rules {
        assert!(logs <= 0b111, "two keys and the switch");
        Rules { rule_set: RuleSet(RuleSetKind::L, logs), ..Rules::with_later_ops(network_id) }
    }

    /// Rule version 6's rule set (1.14) over rule version 1's values: the
    /// table's row 6 (`versions::definition(6)`), its registry, and its
    /// entry's params (`membership::entry_params`, no import file). For the
    /// identity lanes' tests written before the row was in the table; a new
    /// test takes the schedule's rule set at a row-6 entry. Test-only, built
    /// under `cfg(test)` or test-clock alone.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn row6_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_row6_preview()
    }

    /// This rule set's values at rule version 6, as `row6_preview` makes it:
    /// the first chain's rule set (row 6 is its row, so rule set L's values
    /// take the first chain's registry here), row 6's definition, and its
    /// entry's params over these values, so a test keeps its own clock and
    /// roster values (a test schedule's, `Schedule::map_rule_sets`).
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_row6_preview(self) -> Rules {
        let mut r = Rules { version: 6, rule_set: RuleSet(RuleSetKind::V1, 0), ..self };
        r.define(crate::versions::definition(6).expect("the table's row 6"));
        r.apply_params(&crate::membership::entry_params([0; 32])).expect("row 6's entry");
        r
    }

    /// Rule version 7's rule set (1.15, 1.16) as a test uses it:
    /// `row6_preview`'s, then the table's row 7, its definition and its
    /// entry's params (`waves::entry_params`, no waves file). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn row7_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_row7_preview()
    }

    /// This rule set's values at rule version 7 as `row7_preview` makes it,
    /// keeping its own clock and roster values. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_row7_preview(self) -> Rules {
        let mut r = Rules { version: 7, ..self.into_row6_preview() };
        r.define(crate::versions::definition(7).expect("the table's row 7"));
        r.apply_params(&crate::waves::entry_params([0; 32])).expect("row 7's entry");
        r
    }

    /// The pTDH row's rule set (P65) as a test uses it: the pTDH row over
    /// row 8, whatever rows the table puts between them (integration's 1 Dec
    /// ruling): `row7_preview`'s values, row 8's definition with
    /// `ptdh::open`, row 8's entry's params and the pTDH row's, at the pTDH
    /// row's rule version, with row 8's keys and the pTDH row's registered
    /// (`PTDH_OVER_ROW_8`). A family's preview built on it keeps its
    /// meaning as rows are composed before the pTDH row; the table's rows
    /// are tested through their own previews (`row9_preview`) and
    /// schedules. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ptdh_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_ptdh_preview()
    }

    /// This rule set's values at the pTDH row as `ptdh_preview` makes it,
    /// keeping its own clock and roster values. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_ptdh_preview(self) -> Rules {
        let r = self.into_row7_preview();
        let mut r =
            Rules { version: crate::ptdh::RULE_VERSION, rule_set: RuleSet(RuleSetKind::V1, PTDH_OVER_ROW_8), ..r };
        let mut d = crate::versions::definition(8).expect("the table's row 8").clone();
        crate::ptdh::open(&mut d);
        r.define(&d);
        r.apply_params(&crate::handles::entry_params()).expect("row 8's entry");
        r.apply_params(&crate::ptdh::entry_params()).expect("the pTDH row's entry");
        r
    }

    /// P65's own rule set, as its vectors run it ("pTDH over row 7"):
    /// `row7_preview`'s values with the pTDH row's keys registered beside
    /// row 7's (`params::KEYS_PTDH`), row 7's definition with `ptdh::open`,
    /// and the pTDH row's entry's params, at the pTDH row's rule version,
    /// and no other row's keys, so no handle limits. The table puts row 8's
    /// handle limits before the pTDH row (`ptdh_preview`); P65's vectors
    /// pin the pTDH rules alone (integration's 30 Nov ruling). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ptdh_over_row_7(network_id: B32) -> Rules {
        let r = Rules::row7_preview(network_id);
        let mut r =
            Rules { version: crate::ptdh::RULE_VERSION, rule_set: RuleSet(RuleSetKind::V1, PTDH_OVER_ROW_7), ..r };
        let mut d = crate::versions::Definition::of(&r);
        crate::ptdh::open(&mut d);
        r.define(&d);
        r.apply_params(&crate::ptdh::entry_params()).expect("the pTDH row's entry");
        r
    }

    /// The AI row's operations as a test uses them (P61 1.17):
    /// `row9_preview`'s rule set, the row rule version 10 follows, with
    /// `ai::open` over its definition: the shared accounts, wallet policies
    /// and passkeys are on, so the tests meet 1.17's one-wallet-key rule
    /// beside them. Its rule version stays row 9's: the table holds no AI
    /// row, and the rule version that opens it is composed outside this
    /// crate. The row adds no key, so no params. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ai_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_ai_preview()
    }

    /// This rule set's values at `row9_preview`'s with `ai::open` over its
    /// definition, as `ai_preview` makes it, keeping its own clock and
    /// roster values. Its registry is row 9's at any rule version
    /// (`AI_OVER_ROW_9`): the row adds no key. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_ai_preview(self) -> Rules {
        let r = self.into_row9_preview();
        let mut r = Rules { rule_set: RuleSet(r.rule_set.0, AI_OVER_ROW_9), ..r };
        let mut d = crate::versions::Definition::of(&r);
        crate::ai::open(&mut d);
        r.define(&d);
        r
    }

    /// The created assets' rule set as a test uses it, before the table has
    /// the row that opens them: the table's last row's (`ptdh_preview`)
    /// with `assets::open` over its definition. No row
    /// registers `params::KEYS_ASSETS` yet, so `asset_create_fee` keeps its
    /// entry's value, 0; a test sets another itself. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn assets_preview(network_id: B32) -> Rules {
        let mut r = Rules::ptdh_preview(network_id);
        let mut d = crate::versions::Definition::of(&r);
        crate::assets::open(&mut d);
        r.define(&d);
        r
    }

    /// The shared accounts and identity policies row (P61 1.9) alone, as
    /// its tests use it: `ptdh_preview`'s (the pTDH row over row 8), its
    /// definition with `multisig::open`, at the pTDH row's version, its key
    /// values rule set L's, which are the row's entry's
    /// (`multisig::ENTRY`). The table's row 9, which opens them with the
    /// passkeys and the wallet rules, is `row9_preview`. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn multisig_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_multisig_preview()
    }

    /// This rule set's values with the row's definition as
    /// `multisig_preview` makes it, keeping its own clock and roster values.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_multisig_preview(self) -> Rules {
        let mut r = self.into_ptdh_preview();
        let mut d = crate::versions::Definition::of(&r);
        crate::multisig::open(&mut d);
        r.define(&d);
        r
    }

    /// The 6529 NFT's rule set as a test uses it, before the table has the
    /// row that opens it: the pTDH row's rule set (`ptdh_preview`) with
    /// `nft::open` over its definition. No row registers
    /// `params::KEYS_NFT` yet, so each key keeps its entry's value
    /// (`nft::ENTRY`), the rule set's default; a test sets another itself.
    /// It has no held sends, so `faults` refuses it as a row would be
    /// (`nft_held_preview` has both); the handlers' tests use it to run the
    /// NFT's own rules. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn nft_preview(network_id: B32) -> Rules {
        let mut r = Rules::ptdh_preview(network_id);
        let mut d = crate::versions::Definition::of(&r);
        crate::nft::open(&mut d);
        r.define(&d);
        r
    }

    /// The identity control row (the identity control rule) as a test uses
    /// it before the table holds the row: `multisig_preview`'s, its
    /// definition with `control::open`, its key values the entry's
    /// (`control::ENTRY`, which no registry holds yet), and the control rule
    /// in force from time `since_ms` (`control_since_ms`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn control_preview(network_id: B32, since_ms: u64) -> Rules {
        Rules::v1(network_id).into_control_preview(since_ms)
    }

    /// This rule set's values with the control row's definition, as
    /// `control_preview` makes it, keeping its own clock and roster values.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_control_preview(self, since_ms: u64) -> Rules {
        self.into_multisig_preview().with_control(since_ms)
    }

    /// The identity control row over the table's row 9, as the first chain
    /// stacks them (shared accounts, passkeys and the wallet rules; the pTDH
    /// row dormant): `row9_preview`'s, with `control::open` over its
    /// definition and the entry's key values. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn control_row9_preview(network_id: B32, since_ms: u64) -> Rules {
        Rules::row9_preview(network_id).with_control(since_ms)
    }

    /// The identity validator seat's row (rule version 12) as a test uses it
    /// before the table holds the row: `control_preview`'s, its definition
    /// with `validator_seat::open`. It registers no key. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn seat_preview(network_id: B32, since_ms: u64) -> Rules {
        Rules::control_preview(network_id, since_ms).with_seat()
    }

    /// This rule set with `validator_seat::open` over its definition.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_seat(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::validator_seat::open(&mut d);
        self.define(&d);
        self
    }

    /// This rule set with `delay_cap::open` over its definition: the
    /// payment wait cap of rule version 12, before the table holds its
    /// row. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_delay_cap(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::delay_cap::open(&mut d);
        self.define(&d);
        self
    }

    /// This rule set with `seat_admission::open` over its definition: the
    /// seat's reads in the exit's and the keyed merge's admission, before
    /// the table holds the row that opens it. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_seat_unbind_admission(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::seat_admission::open(&mut d);
        self.define(&d);
        self
    }

    /// This rule set with `control::open` over its definition, the control
    /// row's entry's key values (`control::ENTRY`, which no registry holds
    /// yet) and the control rule in force from `since_ms`
    /// (`control_since_ms`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    fn with_control(mut self, since_ms: u64) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::control::open(&mut d);
        self.define(&d);
        for (k, v) in crate::control::ENTRY {
            match k {
                crate::params::SENIOR_DAYS => self.senior_days = v as u8,
                crate::params::MEMBER_CHANGE_DELAY_MS => self.member_change_delay_ms = v as u64,
                _ => unreachable!("a key of KEYS_CONTROL"),
            }
        }
        self.control_since_ms = since_ms;
        self
    }

    /// The proposals row (P61 1.12) as a test uses it before the table holds
    /// the row: `multisig_preview`'s, its definition with `proposals::open`.
    /// Its key values are rule set L's, the row's entry's
    /// (`proposals::ENTRY`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn proposals_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_proposals_preview()
    }

    /// This rule set's values with the row's definition as
    /// `proposals_preview` makes it. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_proposals_preview(self) -> Rules {
        let mut r = self.into_multisig_preview();
        let mut d = crate::versions::Definition::of(&r);
        crate::proposals::open(&mut d);
        r.define(&d);
        r
    }

    /// `nft_preview` with the held sends opened over it
    /// (`nft_held::open`), as rule version 12 has both: units to an address
    /// that never signed wait in a receipt. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn nft_held_preview(network_id: B32) -> Rules {
        let mut r = Rules::nft_preview(network_id);
        let mut d = crate::versions::Definition::of(&r);
        crate::nft_held::open(&mut d);
        r.define(&d);
        r
    }

    /// `ai_preview` with its rule version raised to `version`, for 6529
    /// AI's vectors: their headers carry the rule version that opens the
    /// row (10, as rule versions are numbered by activation day), and step
    /// 4 accepts a header's rule version only up to the one in force (1.3,
    /// row 1), so under 8 or 9 they fail 0x0108. The definition, the
    /// registry and every value stay `ai_preview`'s at any `version`: rows 1
    /// to 9 with the AI row over them, and row 9's keys (`AI_OVER_ROW_9`),
    /// as the rule version that opens the row registers them, whatever row
    /// this crate's table holds at `version` today (row 10, which opens
    /// the AI row with proxy TDH and rule version 10's other rows). So the
    /// key-read features (`keys_in_force`) are row 9's:
    /// identities, native membership and waves on, proxy TDH off. The
    /// page's work figures under `ai_preview` itself are chain-exec's
    /// tests/ai_props.rs's. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ai_preview_at(network_id: B32, version: u32) -> Rules {
        Rules { version, ..Rules::ai_preview(network_id) }
    }

    /// Rule version 11's AI rule set as a test uses it: `ai_preview`'s (the
    /// AI row over row 9) with rule version 11's fee sponsors over its
    /// definition, both modes (P61 1.34, `sponsor::opened`), their entry's
    /// values set directly. The AI row's three take fee modes 1 and 2 there
    /// as any operation does: 1.34 keeps no sponsor from them. Its registry
    /// stays `ai_preview`'s, row 9's keys. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ai_sponsors_preview(network_id: B32) -> Rules {
        crate::sponsor::opened(Rules::ai_preview(network_id), true)
    }

    /// `ai_sponsors_preview` with its rule version raised to `version`, as
    /// `ai_preview_at` raises `ai_preview`'s for 6529 AI's vectors.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ai_sponsors_preview_at(network_id: B32, version: u32) -> Rules {
        Rules { version, ..Rules::ai_sponsors_preview(network_id) }
    }

    /// The model list as a test uses it (6529 AI's part A):
    /// `ai_sponsors_preview`'s rule set (the AI row over row 9, with rule
    /// version 11's fee sponsors) with `ai_models::open` and rule version
    /// 12's change to the AI row (`ai::open_wallet_signers`) and its
    /// refusal of a mode-2 sponsor with rules
    /// (`sponsor::open_mode2_no_rules`) over its definition, as rule
    /// version 12 has them, and its registry
    /// (`params::registered_keys_ai_models_preview`), row 9's keys at any
    /// rule version, since the list adds none. Its rule version stays
    /// `ai_preview`'s: the table holds no row for the list, and the rule
    /// version that opens it is composed outside this crate. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ai_models_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_ai_models_preview()
    }

    /// This rule set's values at `ai_preview`'s with the model list over
    /// them, as `ai_models_preview` makes it, keeping its own clock and
    /// roster values. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_ai_models_preview(self) -> Rules {
        let r = crate::sponsor::opened(self.into_ai_preview(), true);
        assert!(!r.rule_set.is_l(), "the model list goes over the first chain's rule set");
        let mut r = Rules { rule_set: RuleSet(RuleSetKind::V1, AI_MODELS_PREVIEW), ..r };
        let mut d = crate::versions::Definition::of(&r);
        crate::ai_models::open(&mut d);
        crate::ai::open_wallet_signers(&mut d);
        crate::sponsor::open_mode2_no_rules(&mut d);
        r.define(&d);
        r.apply_params(&crate::ai_models::entry_params()).expect("the model list's entry");
        r
    }

    /// `ai_models_preview` with its rule version raised to `version`, for
    /// 6529 AI's part A vectors, whose headers carry a stand-in rule
    /// version above the AI row's (`ai_preview_at`): step 4 accepts a
    /// header's rule version only up to the one in force. The definition,
    /// the registry and every value stay `ai_models_preview`'s at any
    /// `version`, wherever the table puts the list's row: the registry is
    /// row 9's keys and the list's
    /// (`params::registered_keys_ai_models_preview`), so the key-read
    /// features those keys turn on (identities, native membership, waves)
    /// stay on and proxy TDH stays off. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ai_models_preview_at(network_id: B32, version: u32) -> Rules {
        Rules { version, ..Rules::ai_models_preview(network_id) }
    }

    /// This rule set with `proposal_actions::open` over its definition and
    /// proposalFormsFromRuleVersion at the row's entry value, before the
    /// table holds the row. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_proposal_actions_test_only(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::proposal_actions::open(&mut d);
        self.define(&d);
        self.proposal_forms_from_rule_version = crate::proposal_actions::RULE_VERSION;
        self
    }

    /// Proposal actions as the suites that hold rule version 15's behaviour
    /// run them: the table's rows through rule version 15, row 15 among
    /// them, with every entry up to it, its definition with
    /// `proposal_actions::open` (which row 15 has already), at rule version
    /// 15, whose registry and features it keeps, and the gate key at 15, as
    /// row 15's entry sets it. It stops at rule version 15, so a later row
    /// (rule version 17's co-signing and the take-back that sticks) leaves
    /// those suites as they were; a suite for a later rule version builds
    /// on the table at that version. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn proposal_actions_preview(network_id: B32) -> Rules {
        let mut r = Rules::v1(network_id);
        for v in 1..=crate::proposal_actions::RULE_VERSION {
            r.version = v;
            if let Some(d) = crate::versions::definition(v) {
                r.define(d);
            }
            if let Some(p) = crate::versions::entry_params(v) {
                if r.apply_params(&p).is_err() {
                    unreachable!("a shipped row's entry applies");
                }
            }
        }
        let mut r = r.with_proposal_actions_test_only();
        r.proposal_forms_from_rule_version = r.version;
        r
    }

    /// This rule set with `fail_closed::open` over its definition: rule
    /// version 11's failing closed, before the table holds its row.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_fail_closed(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::fail_closed::open(&mut d);
        self.define(&d);
        self
    }

    /// Row 9's rule set as a test uses it: `row7_preview`'s, then the
    /// table's rows 8 and 9, row 9's definition (`multisig::open`,
    /// `passkeys::open`, `wallet_rules::open`) and each row's entry's
    /// params. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn row9_preview(network_id: B32) -> Rules {
        Rules::v1(network_id).into_row9_preview()
    }

    /// This rule set's values at row 9 as `row9_preview` makes it, keeping
    /// its own clock and roster values. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_row9_preview(self) -> Rules {
        let mut r = Rules { version: 9, ..self.into_row7_preview() };
        r.define(crate::versions::definition(9).expect("the table's row 9"));
        for row in 8..=9 {
            let entry = crate::versions::entry_params(row).expect("a row's entry");
            r.apply_params(&entry).expect("the row's entry");
        }
        r
    }

    /// The wallet rules (P61 1.29) as their tests use them:
    /// `multisig_preview`'s, its definition with `passkeys::open` and
    /// `wallet_rules::open`. The table's row 9 is `row9_preview`. This
    /// crate's unit tests only (no_bare_prices holds a definition put in
    /// force to its sites); other crates' tests compose it with
    /// `Rules::define`.
    #[cfg(test)]
    pub fn wallet_preview(network_id: B32) -> Rules {
        let mut r = Rules::multisig_preview(network_id);
        let mut d = crate::versions::Definition::of(&r);
        crate::passkeys::open(&mut d);
        crate::wallet_rules::open(&mut d);
        r.define(&d);
        r
    }

    /// Rule version 8's handle limits (P61) over rule version 7's rule set,
    /// as P61's rv8 vectors run them ("the handles over row 7"):
    /// `row7_preview`'s values with the limits' three keys registered beside
    /// row 7's (`params::KEYS_HANDLES`) and their entry's params, at rule
    /// version 8, and no pTDH row, so no P65 mask upkeep. The table's row 8
    /// is the same registry (`params::registered_keys(8)`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn handles_preview(network_id: B32) -> Rules {
        Rules::row7_preview(network_id).with_handles_over_row_7()
    }

    /// `handles_preview` over this rule set's values, as `into_row7_preview`
    /// makes them. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_handles_preview(self) -> Rules {
        self.into_row7_preview().with_handles_over_row_7()
    }

    /// This rule set, a rule version 7 one, with the handle limits over it
    /// (`handles_preview`): its definition and values kept, the limits'
    /// keys registered and their entry's params applied. For the vectors'
    /// rule set built from a schedule's rule version 7. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_handles_over_row_7(self) -> Rules {
        assert_eq!(self.version, 7, "the handle limits go over a rule version 7 rule set");
        assert!(!self.rule_set.is_l(), "over the first chain's rule set");
        let mut r = Rules { version: 8, rule_set: RuleSet(RuleSetKind::V1, HANDLES_OVER_ROW_7), ..self };
        let mut d = crate::versions::Definition::of(&r);
        crate::handles::open(&mut d);
        r.define(&d);
        r.apply_params(&crate::handles::entry_params()).expect("the handle limits' entry");
        r
    }

    /// The Ethereum input's rule set (P61 rule version 13) as a test uses
    /// it apart from the table's row 13, which opens it: `ptdh_preview`'s,
    /// with `eth_input::open` over its definition and `eth_input::ENTRY`'s
    /// values, ethStart `start`. Rule version 1's registry holds no
    /// `params::KEYS_ETHIN`, so the values are set in place, not by an
    /// entry. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn eth_input_preview(network_id: B32, start: EthStart) -> Rules {
        Rules::v1(network_id).into_eth_input_preview(start)
    }

    /// This rule set's values with the Ethereum input as
    /// `eth_input_preview` makes it, keeping its own clock and roster
    /// values. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_eth_input_preview(self, start: EthStart) -> Rules {
        let mut r = self.into_ptdh_preview();
        // A table whose input row comes before the pTDH row has it open
        // there already.
        if !r.eth_input() {
            let mut d = crate::versions::Definition::of(&r);
            crate::eth_input::open(&mut d);
            r.define(&d);
        }
        crate::eth_input::set_entry_values(&mut r, start);
        r
    }

    /// The listed contracts (P61 1.24) as a test uses them, before the
    /// table has row 18: `eth_input_preview`'s with
    /// `eth_lines::set_entry_values` (maxEthLines 32, ethLineProofMs, every
    /// line unset, ethAttestWindow 1). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn eth_lines_preview(network_id: B32, start: EthStart) -> Rules {
        let mut r = Rules::v1(network_id).into_eth_input_preview(start);
        crate::eth_lines::set_entry_values(&mut r);
        r
    }

    /// The listed contracts, the outbox and the bridge (P61 1.24 to 1.26)
    /// as a test uses them: `eth_lines_preview`'s with the outbox's and the
    /// bridge's entry values, and `assets::open` (rule version 12's created
    /// assets, whose BALANCE_TRANSFER carries a bridged asset) and
    /// `bridge::open` over its definition. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn bridge_preview(network_id: B32, start: EthStart) -> Rules {
        Rules::eth_lines_preview(network_id, start).into_bridge_preview()
    }

    /// This rule set with the outbox's and the bridge's entry values,
    /// `assets::open` and `bridge::open`, keeping everything else.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn into_bridge_preview(self) -> Rules {
        let mut r = self;
        let mut d = crate::versions::Definition::of(&r);
        crate::assets::open(&mut d);
        crate::bridge::open(&mut d);
        r.define(&d);
        crate::outbox::set_entry_values(&mut r);
        crate::bridge::set_entry_values(&mut r);
        r
    }

    /// The 6529 NFT market's rule set as a test uses it, before the table
    /// has the row that opens it: the NFT's with its held sends
    /// (`nft_held_preview`), with `market::open` over its definition. No row
    /// registers `params::KEYS_MARKET` yet, so each key keeps its entry's
    /// value (`market::ENTRY`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn market_preview(network_id: B32) -> Rules {
        let mut r = Rules::nft_held_preview(network_id);
        let mut d = crate::versions::Definition::of(&r);
        crate::market::open(&mut d);
        r.define(&d);
        r
    }

    /// 6529 AI's paid channels' rule set as their suites use it (P61 "6529
    /// AI's paid channels: rule version 15"): the table's rows through
    /// `ai_channels::RULE_VERSION`, row 15, which opens them, with every
    /// entry up to it, as `proposal_actions_preview` builds it, ethStart a
    /// test's (`schedule::TEST_ETH_START`, the cut sets the real one), then
    /// `ai_channels::open` over its definition and the channels' entry
    /// (`ai_channels::entry_params`), which row 15 has already, at rule
    /// version 15. Its registry is row 15's keys, the channels' among them
    /// (`params::registered_keys_ai_channels_preview`). It stops at rule
    /// version 15, so a later row leaves the suites as they were.
    /// `minTxRuleVersion` stays the chain's; a replay of 6529 AI's file sets
    /// its stand-in (`ai_channels::VECTORS_MIN_TX_RULE_VERSION`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn ai_channels_preview(network_id: B32) -> Rules {
        let mut r = Rules::v1(network_id);
        for v in 1..=crate::ai_channels::RULE_VERSION {
            r.version = v;
            if let Some(d) = crate::versions::definition(v) {
                r.define(d);
            }
            if let Some(p) = crate::versions::entry_params(v) {
                if r.apply_params(&p).is_err() {
                    unreachable!("a shipped row's entry applies");
                }
            }
        }
        r.eth_start = crate::schedule::TEST_ETH_START;
        let mut r = Rules {
            version: crate::ai_channels::RULE_VERSION,
            rule_set: RuleSet(RuleSetKind::V1, AI_CHANNELS_PREVIEW),
            ..r
        };
        let mut d = crate::versions::Definition::of(&r);
        crate::ai_channels::open(&mut d);
        r.define(&d);
        if r.apply_params(&crate::ai_channels::entry_params()).is_err() {
            unreachable!("the channels' entry applies over the last row");
        }
        r
    }

    /// Whether the rule set runs 6529 AI's paid channels (P61 "6529 AI's
    /// paid channels: rule version 15"): the row that opens them calls
    /// `ai_channels::open`, which adds CHANNEL_OPEN at opVersion 1.
    pub fn ai_channels(&self) -> bool {
        self.runs(code::CHANNEL_OPEN, 1)
    }

    /// Founder-run champions' rule set as their suites use it (P61
    /// "Founder-run champions: rule version 17"): the table's rows before
    /// `champions::RULE_VERSION`, through row 16, each row's definition and
    /// entry, ethStart a test's (`schedule::TEST_ETH_START`, the cut sets
    /// the real one), then `champions::open` over its definition at rule
    /// version 17. Its registry is row 16's keys (`CHAMPIONS_PREVIEW`): the
    /// champions register none. So it holds the champions alone, without
    /// the delayed payments and co-signing that row 17 opens beside them,
    /// as the suites were written; the table's rule version 17 holds all
    /// three. `minTxRuleVersion` stays the chain's. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn champions_preview(network_id: B32) -> Rules {
        let mut r = Rules::v1(network_id);
        for v in 1..crate::champions::RULE_VERSION {
            r.version = v;
            if let Some(d) = crate::versions::definition(v) {
                r.define(d);
            }
            if let Some(p) = crate::versions::entry_params(v) {
                if r.apply_params(&p).is_err() {
                    unreachable!("a shipped row's entry applies");
                }
            }
        }
        r.eth_start = crate::schedule::TEST_ETH_START;
        let mut r = Rules {
            version: crate::champions::RULE_VERSION,
            rule_set: RuleSet(RuleSetKind::V1, CHAMPIONS_PREVIEW),
            ..r
        };
        let mut d = crate::versions::Definition::of(&r);
        crate::champions::open(&mut d);
        r.define(&d);
        r
    }

    /// Whether the rule set runs founder-run champions (P61 "Founder-run
    /// champions: rule version 17"): the definition's flag, which the row
    /// that opens them sets with their three operations
    /// (`champions::open`). Rule version 17 and the switch after it run
    /// them; rule versions 1 to 16 and rule set L run none of it.
    pub fn champions(&self) -> bool {
        self.champions
    }

    /// Champion key creation also requires the underlying champion rules.
    /// Row 19 first meets both conditions on the first chain.
    pub fn champion_keys(&self) -> bool {
        self.champion_keys && self.champions
    }

    /// Whether the rule set has messaging devices (P61 "Messaging devices
    /// and records", rule version 18, proposed): it accepts opType 0x0210
    /// MLS_DEVICE_SET (`mls_devices::open`). The section registers no key
    /// and sets no flag, so every rule of it that is not an operation's own
    /// is gated on this, never on a version number (the draft rules lines
    /// 26062-26064): CAPABILITY_REVOKE's, GRANT_END's
    /// and MERGE_WORK's step 3 deletion of the key's MlsDevice record,
    /// their prices one read higher, and the commit rule's two unit kinds.
    /// Row 18 of the table runs it first.
    pub fn devices(&self) -> bool {
        self.ops.iter().any(|&(c, _)| c == code::MLS_DEVICE_SET)
    }

    /// Whether the rule set has the decision export (P61 1.28 "Decision
    /// export", rule version 18): it runs DECISION_EXPORT_SET, which
    /// `decisions_export::open` adds. It needs rule version 7's decisions
    /// (`waves`): a rule set with it and without them is invalid
    /// (`faults`). Row 18 of the table and the switch after it run it; rule
    /// versions 1 to 17 and rule set L run none of it.
    pub fn decision_export(&self) -> bool {
        self.runs(code::DECISION_EXPORT_SET, 1)
    }

    /// Rule version 18's decision export as a test composes it: the
    /// table's rows through row 17 with their entries, each row's
    /// definition and price table, ethStart a test's
    /// (`schedule::TEST_ETH_START`, the cut sets the real one), then
    /// `decisions_export::open` over row 17's definition at rule version
    /// 18, whose price table it keeps. Its registry is row 17's keys at any
    /// rule version (`EXPORT_PREVIEW`): the export registers none, and row
    /// 18 of the table, which registers its other families' keys, has its
    /// own. `minTxRuleVersion` stays the chain's. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn export_preview(network_id: B32) -> Rules {
        let mut r = Rules::v1(network_id);
        for v in 1..crate::decisions_export::RULE_VERSION {
            r.version = v;
            if let Some(d) = crate::versions::definition(v) {
                r.define(d);
            }
            if let Some(p) = crate::versions::entry_params(v) {
                if r.apply_params(&p).is_err() {
                    unreachable!("a shipped row's entry applies");
                }
            }
        }
        r.eth_start = crate::schedule::TEST_ETH_START;
        let mut r = Rules {
            version: crate::decisions_export::RULE_VERSION,
            rule_set: RuleSet(RuleSetKind::V1, EXPORT_PREVIEW),
            ..r
        };
        let mut d = crate::versions::Definition::of(&r);
        crate::decisions_export::open(&mut d);
        r.define(&d);
        r
    }

    /// The decision export's preview with the outbox registered, as a test
    /// of the switch to $6529 uses it before the table has the row that
    /// opens the outbox (P61 1.25 and 1.31, "At the switch to $6529"):
    /// `export_preview`'s rule set with the outbox's entry values
    /// (`outbox::set_entry_values`), its registry row 17's keys and the
    /// outbox's (`OUTBOX_PREVIEW`), so it holds outboxValueRegister.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn outbox_preview(network_id: B32) -> Rules {
        let mut r = Rules { rule_set: RuleSet(RuleSetKind::V1, OUTBOX_PREVIEW), ..Rules::export_preview(network_id) };
        crate::outbox::set_entry_values(&mut r);
        r
    }

    /// Rule version 19's pools as a test composes them (P61 "Pools"),
    /// before the table has the row that opens them: `export_preview`'s
    /// rule set at rule version 19 (`pools::RULE_VERSION`) with
    /// `pools::open` over its definition, whose price table it keeps, and
    /// the pools' entry (`pools::entry_params`). Its registry is row 17's
    /// keys and the pools' (`POOLS_PREVIEW`), so it holds poolCreateFee and
    /// minLiquidity. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn pools_preview(network_id: B32) -> Rules {
        let mut r = Rules {
            version: crate::pools::RULE_VERSION,
            rule_set: RuleSet(RuleSetKind::V1, POOLS_PREVIEW),
            ..Rules::export_preview(network_id)
        };
        let mut d = crate::versions::Definition::of(&r);
        crate::pools::open(&mut d);
        r.define(&d);
        if r.apply_params(&crate::pools::entry_params()).is_err() {
            unreachable!("the pools' entry applies over their registry");
        }
        r
    }

    /// Whether the rule set runs contract wallets' approvals read from
    /// Ethereum (P61 "6529 Approvals v2 on Ethereum: rule version 18",
    /// proposed): the definition's flag, which the row that brings them
    /// sets (`approvals::open`), at `approvals::RULE_VERSION` or later.
    /// Below it a definition that lists them runs none of it, as the
    /// section's vectors hold under the rule version before. Where it is
    /// false, keyType 3 and APPROVAL_PROVE are refused whatever the gate,
    /// no address is marked and 3.2's floor has no marks. Rule set L runs
    /// none of it.
    pub fn eth_approvals(&self) -> bool {
        self.eth_approvals && self.version >= crate::approvals::RULE_VERSION
    }

    /// Whether the rule set runs contract wallets' delegates (P61 "A
    /// contract wallet's delegate: rule version 19", proposed): the
    /// definition's flag, which the row that brings them sets
    /// (`wallet_delegates::open`), at `wallet_delegates::RULE_VERSION` or
    /// later, over rule version 18's approvals (`eth_approvals`), whose
    /// gate it shares. Without them the flag alone opens nothing. Where it
    /// is false, keyType 24 is refused whatever the gate
    /// (`wallet_delegates::signs`). Rule set L runs none of it.
    pub fn wallet_delegates(&self) -> bool {
        self.wallet_delegates && self.version >= crate::wallet_delegates::RULE_VERSION && self.eth_approvals()
    }

    /// The header item counts 0x0D01's step 6 takes (field 1, and field 3
    /// for CHILD; `eth_proof::header_fields`): Prague's 21, and Amsterdam's
    /// 23 beside it where the definition has `amsterdam_headers`. Each
    /// header and its child is read alone, so a 21-item header and a
    /// 23-item child are taken together. The handler and the API read the
    /// same counts.
    pub fn eth_header_items(&self) -> &'static [usize] {
        if self.amsterdam_headers {
            &crate::eth_proof::AMSTERDAM_HEADER_ITEMS
        } else {
            &crate::eth_proof::HEADER_ITEMS
        }
    }

    /// Submission edits (P61, "Submission edits: rule version 17") over
    /// rule version 7's rule set, as its vectors run them:
    /// `row7_preview`'s values, rule version and registry, with
    /// `submission_edit::open` over its definition. The edits add no key,
    /// so no entry params. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn submission_edit_over_row_7(network_id: B32) -> Rules {
        Rules::row7_preview(network_id).with_submission_edit()
    }

    /// This rule set, one with rule version 7's decisions, with submission
    /// edits opened over its definition (`submission_edit_over_row_7`): its
    /// values, rule version and registry kept. For a test of the edits over
    /// a later row's rule set (`handles_preview`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_submission_edit(self) -> Rules {
        assert!(self.waves(), "submission edits go over a rule set with rule version 7's decisions");
        let mut r = self;
        let mut d = crate::versions::Definition::of(&r);
        crate::submission_edit::open(&mut d);
        r.define(&d);
        r
    }

    /// Curation (P61 "Curation", proposed) over rule version 7's rule set,
    /// as its vectors run them: `row7_preview`'s values, rule version and
    /// registry, with `curation::open` over its definition. Curation adds
    /// no key, so no entry params. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn curation_over_row_7(network_id: B32) -> Rules {
        Rules::row7_preview(network_id).with_curation()
    }

    /// This rule set, one with rule version 7's waves and decisions, with
    /// curation opened over its definition (`curation_over_row_7`): its
    /// values, rule version and registry kept. For a test of curation over
    /// a later row's rule set (`handles_preview`). Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_curation(self) -> Rules {
        assert!(self.waves(), "curation goes over a rule set with rule version 7's waves and decisions");
        let mut r = self;
        let mut d = crate::versions::Definition::of(&r);
        crate::curation::open(&mut d);
        r.define(&d);
        r
    }
}

/// `RuleSet`'s second field on the first chain's rule set for the outbox's
/// preview (`Rules::outbox_preview`): its registry at any rule version is
/// row 17's keys and `params::KEYS_OUTBOX`
/// (`params::registered_keys_outbox_preview`). Test-only. 0x05, a value of
/// its own: a registry is found by this value alone, so every tag differs
/// (`the_test_registry_tags_are_distinct`).
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const OUTBOX_PREVIEW: u8 = 0x05;

/// `RuleSet`'s second field on the first chain's rule set for the pools'
/// preview (`Rules::pools_preview`): its registry at any rule version is
/// row 17's keys and `params::KEYS_POOLS`
/// (`params::registered_keys_pools_preview`). Test-only. 0x06, a value of
/// its own: a registry is found by this value alone, so every tag differs
/// (`the_test_registry_tags_are_distinct`).
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const POOLS_PREVIEW: u8 = 0x06;

/// `RuleSet`'s second field on the first chain's rule set for the decision
/// export's tests (`Rules::export_preview`): its registry at any rule
/// version is row 17's keys, the export adding none. Test-only. 0x03, a
/// value of its own: a registry is found by this value alone, so every tag
/// differs (`the_test_registry_tags_are_distinct`).
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const EXPORT_PREVIEW: u8 = 0x03;

/// `RuleSet`'s second field on the first chain's rule set for founder-run
/// champions' tests (`Rules::champions_preview`): its registry at any rule
/// version is row 16's keys, the champions adding none.
/// Test-only. 0x02, a value of its own: a registry is found by this value
/// alone, so every tag differs (`the_test_registry_tags_are_distinct`).
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const CHAMPIONS_PREVIEW: u8 = 0x02;

/// `RuleSet`'s second field on the first chain's rule set for the handle
/// limits over row 7 (`Rules::handles_preview`): its registry at rule
/// version 8 is row 7's keys and `params::KEYS_HANDLES`
/// (`params::registered_keys_handles_over_row_7`). Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const HANDLES_OVER_ROW_7: u8 = 0x80;

/// `RuleSet`'s second field on the first chain's rule set for the handle
/// corrections' stand-in registry (`Schedule::new_handle_fixes_stand_in`):
/// its registry at rule version 11 is row 11's keys and
/// `handle_fix::KEYS`. This crate's tests alone. 0x04, a value of its own:
/// a registry is found by this value alone, so every tag differs
/// (`the_test_registry_tags_are_distinct`).
#[cfg(test)]
pub(crate) const HANDLE_FIXES_AT_11: u8 = 0x04;

impl Rules {
    /// This rule set on the handle corrections' stand-in registry
    /// (`HANDLE_FIXES_AT_11`), its definition and values kept. This crate's
    /// tests alone.
    #[cfg(test)]
    pub(crate) fn into_handle_fixes_stand_in(self) -> Rules {
        Rules { rule_set: RuleSet(RuleSetKind::V1, HANDLE_FIXES_AT_11), ..self }
    }
}

/// `RuleSet`'s second field on the first chain's rule set for P65's own
/// rule set (`Rules::ptdh_over_row_7`): its registry at the pTDH row's rule
/// version is row 7's keys and `params::KEYS_PTDH`
/// (`params::registered_keys_ptdh_over_row_7`). Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const PTDH_OVER_ROW_7: u8 = 0x40;

/// `RuleSet`'s second field on the first chain's rule set for the model
/// list's tests (`Rules::ai_models_preview`): its registry at any rule
/// version is row 9's keys and `params::KEYS_AI_MODELS`
/// (`params::registered_keys_ai_models_preview`). Test-only. 0x10, a value
/// of its own: a registry is found by this value alone, so every tag
/// differs (`the_test_registry_tags_are_distinct`).
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const AI_MODELS_PREVIEW: u8 = 0x10;

/// `RuleSet`'s second field on the first chain's rule set for 6529 AI's
/// paid channels' tests (`Rules::ai_channels_preview`): its registry at
/// any rule version is row 15's keys and
/// `params::KEYS_AI_CHANNELS` (`params::registered_keys_ai_channels_preview`).
/// Test-only. 0x01, a value of its own: a registry is found by this value
/// alone, so every tag differs (`the_test_registry_tags_are_distinct`).
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const AI_CHANNELS_PREVIEW: u8 = 0x01;

/// `RuleSet`'s second field on the first chain's rule set for the AI row
/// over row 9 (`Rules::ai_preview`): its registry at any rule version is
/// row 9's keys (`params::registered_keys(9)`), as the rule version that
/// opens the row, which adds no key, registers them. So `ai_preview_at`,
/// at the rule version 6529 AI's vectors name, has the keys its
/// definition has. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const AI_OVER_ROW_9: u8 = 0x08;

/// `RuleSet`'s second field on the first chain's rule set for the pTDH row
/// over row 8 (`Rules::ptdh_preview`): its registry at the pTDH row's rule
/// version is row 8's keys and `params::KEYS_PTDH`
/// (`params::registered_keys_ptdh_over_row_8`), whatever rows the table
/// puts between. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const PTDH_OVER_ROW_8: u8 = 0x20;

/// The two assets a currencyAsset may name (3.2): $fake6529 and $6529.
/// Entry 0's is $fake6529 and only the switch changes it (3.4 rule 6,
/// `Schedule::check`).
pub fn currencies() -> [B32; 2] {
    [ids::asset_fake6529(), ids::asset_6529()]
}

impl Rules {
    /// Rule version 1, gated (CHAIN-SPEC 1.3): the
    /// chain's first rule set, the one entry 0 starts. It accepts one
    /// operation, BALANCE_TRANSFER (0x0901) at opVersion 1, signed by the
    /// wallet of an address account: principal zero (else 0x020C), to an
    /// address (recipientKind 2, else 0x010A), with no memo (else 0x010D),
    /// credited at once with no pending credit, its admission bound
    /// counting the recipient's new state (least maxWork 143,200 at
    /// launch). Every other operation P40 or P61 defines fails 0x0107 at
    /// step 1, before its body is decoded (`SignedTx::decode_admitted`).
    /// Its values are 3.2's: entry 0's 81 keys, `with_later_ops`'s but for
    /// the launch's exclusion values, faultExclusionFrom 0 and
    /// safetyExclusion 0 (8.5), systemWorkBps 1,000 and paddedVoteBytes 466
    /// (3.2). The 22 [L] keys are not registered; their
    /// fields keep rule set L's values, which nothing in rule version 1
    /// reads.
    ///
    /// The rules of the later rule versions, the text CHAIN-SPEC marks [L]
    /// (identities, policies and shared accounts, pending credits, payout
    /// routes, award delivery, session keys and grants), are
    /// `Rules::with_later_ops`, which the tests of those operations and
    /// the spec's vectors for them run under.
    ///
    /// Its definitions, the operation and its fields, are rule version 1's
    /// row of `versions::FIRST_CHAIN` (`versions::definition(1)`), which
    /// narrows rule set L's.
    pub fn v1(network_id: B32) -> Rules {
        let mut r = Rules {
            fault_exclusion_from: 0,
            safety_exclusion: 0,
            // 3.2: at 5.4's cold read price the worst
            // day's must-end system work is about 56% of a day at 1,000
            // (vector v1BudgetDays); rule set L keeps 250.
            system_work_bps: 1_000,
            // 3.2: one Tor cell of data after the
            // transport's framing, a 2-byte length, 12 bytes of yamux, a
            // 2-byte noise length and a 16-byte tag; rule set L keeps 498
            // until its own re-derivation.
            padded_vote_bytes: 466,
            rule_set: RuleSet(RuleSetKind::V1, 0),
            #[cfg(feature = "test-clock")]
            action_prefix: false,
            #[cfg(feature = "test-clock")]
            model_panel: None,
            #[cfg(feature = "test-clock")]
            nft_limits: None,
            ..Rules::with_later_ops(network_id)
        };
        r.define(crate::versions::definition(1).expect("rule version 1 is the table's first row"));
        r
    }

    /// Rule set L (CHAIN-SPEC appendix A): rule version 1's values with the
    /// operations of the later rule versions open, the rule set CHAIN-SPEC's
    /// [L] text describes, which the reference runs only in its vectors.
    /// Not a rule set any block runs (`Rules::v1` is). In it:
    /// - every value of 3.2's table, the 22 [L] keys among them, with
    ///   faultExclusionFrom 1 and safetyExclusion 1, `Rules::params`
    ///   encoding them as entry 0's RuleParams (103 keys);
    /// - key types 1 and 2 only;
    /// - fee mode 3 only, the payer's own $fake6529, a pre-identity wallet
    ///   included, which pays from its address's balance;
    /// - no allowance units, sponsors or Ethereum references;
    /// - the first operation set, in opVersion 1, with account policies
    ///   (CHAIN-SPEC 1.9): role 0 and up to 15 co-signers on an operation a
    ///   policy governs, policies of up to 16 members;
    /// - wallet-only identity, money, shared-account and grant operations,
    ///   so a session key does profile, ratings, its own nonce skips and
    ///   its own revocation only;
    /// - $fake6529 as the fee asset;
    /// - grants only to session keys, for REP, NIC and the profile: the
    ///   limited key, which at worst spends the
    ///   rating budget. No proxies, no flags, no acceptance step; budgets
    ///   for REP, NIC and fees in $fake6529 only, with exactly one fee
    ///   budget;
    /// - principal zero for IDENTITY_CREATE, and for an address account's
    ///   PENDING_CLAIM, AWARD_DELIVERY_SET and AWARD_CLAIM; a transfer from
    ///   an identity or a shared account, to an address or a principal,
    ///   with a memo; pending credits (1.10).
    pub fn with_later_ops(network_id: B32) -> Rules {
        let cap = |max_items, max_bytes, max_ru| SectionCap { max_items, max_bytes, max_ru };
        let none = SectionCap::default();
        Rules {
            version: 1,
            network_id,
            slot_ms: 30_000,
            slots_per_epoch: 8,
            block_send_ms: 500,
            vote_deadline_ms: 17_000,
            backup_delay_ms: 0,
            block_max_bytes: 16_384,
            block_max_home_bytes: 16_384,
            padded_vote_bytes: 498,
            max_tx_bytes: 4_096,
            consensus_reserve_bytes: 2_048,
            section_caps: [
                cap(1, 128, 0),                 // CONTEXT
                cap(16, 2_048, 0),              // SYSTEM
                cap(16, 6_144, 0),              // VOTES
                cap(8, 6_144, 0),               // AUTH
                cap(4, 4_096, 0),               // FAULTS
                cap(1_024, 15_760, 20_000_000), // TXS
                none,                           // BLOCK_SIGNATURE
                none,                           // INFERENCE
                none,
                none,
                none,
                none, // INCLUSION_LISTS
                none, // STORE_ATTACHMENT
            ],
            hold_ms: 20_000,
            aggregate_forward_bound: 32,
            vote_msgs_per_vote_message: 24,
            vote_messages_per_committee: 4,
            block_topic_degree: 8,
            tx_topic_degree: 3,
            block_push_count: 8,
            session_clients_per_home: 3,
            vote_subnets: 1,
            hold_random_wait_ms: 20_000,
            tx_topic_max_items: 64,
            tx_topic_max_bytes: 16_384,
            committee_cap: 200,
            max_committees_per_slot: 16,
            min_vote_weight: 0,
            vote_inclusion_epochs: 2,
            max_validator_keys_per_account: 16,
            max_roster_keys: 13_796,
            roster_fix_ms: 79_200_000,
            fault_window_days: 5,
            incident_ladder: IncidentLadder {
                first: 30,
                second: 365,
                third: 1_461,
                lookback_days: 730,
                margin_days: 7,
            },
            fault_exclusion_from: 1,
            safety_exclusion: 1,
            proposer_window_epochs: 0,
            fork_choice_version: 1,
            proposer_boost_pct: 40,
            finality_num: 2,
            finality_den: 3,
            floor_num: 1,
            floor_den: 2,
            active_window_ms: DAY_MS,
            lease_ms: 7 * DAY_MS,
            cap_bps: 1_999,
            cap_min_parties: 6,
            proposer_boost_window_bps: 10_000,
            min_tx_rule_version: 1,
            max_validity_ms: DAY_MS,
            max_tx_work: 6_000_000,
            nonce_window: 16,
            max_session_lifetime_ms: 365 * DAY_MS,
            max_session_keys: 64,
            max_grants: 256,
            max_ratings_per_rater: 4_096,
            max_vote_abs: (1 << 53) - 1,
            handle_cooldown_ms: 30 * DAY_MS,
            handle_adoption_window_ms: 365 * DAY_MS,
            pending_expiry_ms: 30 * DAY_MS,
            max_pending_per_sender: 64,
            max_pending_per_recipient: 64,
            max_payout_recipients: 32,
            max_payout_credits: 1_024,
            recovery_delay_ms: 30 * DAY_MS,
            min_pending_amount: 10u128.pow(18),
            max_wallets_per_identity: 16,
            max_shared_members: 16,
            policy_delay_ms: 2 * DAY_MS,
            max_proposal_ms: 30 * DAY_MS,
            max_open_proposals: 20,
            senior_days: 2,
            keep_wait_ms: 7 * DAY_MS,
            max_merged_aliases: 8,
            import_file_hash: [0; 32],
            rejoin_wait_ms: DAY_MS,
            import_records_per_block: 8_192,
            // The identity control row's own key at its entry's value; rule
            // set L doesn't register it.
            member_change_delay_ms: 7 * DAY_MS,
            // Rule version 7's [7] keys at its entry's values (1.15, 1.16);
            // rule set L registers none of them.
            waves_import_file_hash: [0; 32],
            handle_fix_file_hash: [0; 32],
            max_decisions_per_wave: 64,
            max_entries_per_author: 255,
            min_gap_ms: 3_600_000,
            max_gap_ms: 6_307_200_000_000,
            max_time_lock_ms: 2_592_000_000,
            max_live_pauses: 16,
            max_active_entries: 1_024,
            max_votes_per_voter: 256,
            // The pTDH row's [pTDH] keys at its entry's values (P65 section
            // 11); rule set L registers none of them.
            max_grantees_per_tx: 20,
            max_grants_per_grantor: 4_096,
            max_scope_items: 8,
            max_narrow_scopes: 64,
            max_revokes_per_tx: 16,
            min_grant_amount: 1,
            grant_scan_wait_ms: 7_200_000,
            // Escrow's keys at its entry's values (`escrow::ENTRY`).
            max_escrow_ms: 30_240_000_000,
            escrow_settle_margin_ms: 604_800_000,
            escrow_end_retries: 7,
            // Read only where a rule set registers it (`KEYS_HELD`).
            held_from_rule_version: 0,
            // The created assets' key at its entry's value (catalogue F.7,
            // TQ-F6: the create fee starts at 0); no rule set before the
            // row that opens them registers it.
            asset_create_fee: 0,
            // The pools' keys at their entry's values (`pools::ENTRY`); no
            // rule set before the row that opens them registers them.
            pool_create_fee: 0,
            min_liquidity: 1_000,
            // The 6529 NFT's keys at their entry's values (`nft::ENTRY`);
            // no rule set before the row that opens the NFT registers them.
            max_mint_recipients: 16,
            max_royalty_bps: 10_000,
            collection_create_fee: 0,
            max_work_creators: 16,
            max_batch_fills: 0,
            max_allowance_ms: 0,
            max_grants_per_unit: 0,
            max_set_members: 0,
            custody_max_ms: 0,
            max_grant_ms: 0,
            max_script_bytes: 0,
            max_library_bytes: 0,
            standing_max_seats: 0,
            standing_min_days: 0,
            standing_notice_days: 0,
            standing_notice_max_days: 0,
            standing_notice_bytes_per_day: 0,
            standing_claim_window_days: 0,
            standing_max_nodes: 0,
            standing_window_days: 0,
            standing_swap_days: 0,
            max_participants: 0,
            store_audit_days: 0,
            store_join_openings: 0,
            store_audit_openings: 0,
            store_seed_keep_days: 0,
            store_min_bytes: 0,
            store_max_bytes: 0,
            store_move_min_days: 0,
            max_attesters: 0,
            store_reveal_share_bps: 0,
            standing_seed_lead_ms: 0,
            max_machine_states: 0,
            max_machine_transitions: 0,
            max_script_deps: 0,
            max_attest_body_bytes: 0,
            max_attest_slots: 0,
            max_mirrors: 0,
            endow_draw_bps: 0,
            endow_draw_gap_ms: 0,
            endow_holder_age_ms: 0,
            max_lock_ms: 0,
            max_slots_per_work: 0,
            max_recipes_per_work: 0,
            max_recipe_inputs: 0,
            max_recipe_outputs: 0,
            max_citations: 0,
            max_work_classes: 16,
            max_split_recipients: 16,
            max_mint_units: 16,
            draft_life_ms: 30 * DAY_MS,
            work_create_fee: 0,
            max_window_ms: 365 * DAY_MS,
            // The held sends' keys at their entry's values
            // (`nft_held::ENTRY`).
            max_receipts_per_recipient: 64,
            max_receipts_per_sender: 64,
            receipt_expiry_ms: 30 * DAY_MS,
            // Read only where a rule set registers it
            // (`proposal_actions::KEYS`).
            proposal_forms_from_rule_version: 0,
            // The wallet rules' key at its entry's value (rule version 9,
            // proposed); rule set L does not register it.
            everyday_reserve: crate::wallet_rules::EVERYDAY_RESERVE,
            hold_window_factor: crate::holds::HOLD_WINDOW_FACTOR,
            hold_delay_ms: crate::holds::HOLD_DELAY_MS,
            hold_life_ms: crate::holds::HOLD_LIFE_MS,
            // Read only where a definition opens co-signing, whose row
            // registers the key (`cosign::entry_params_at`).
            wallet_cosign_from_rule_version: 0,
            // Read only where a definition opens contract wallets'
            // approvals, whose row registers the keys
            // (`approvals::entry_params`); the gate closed.
            eth_approval_lifetime_ms: 0,
            approvals_contract: [0; 20],
            approval_facts_until: 0,
            // The network account's keys at their entry's values
            // (`network::entry_params`); no rule set registers them before
            // the row that opens the NETWORK forms.
            network_slow_num: crate::network::ENTRY_SLOW_NUM,
            network_slow_den: crate::network::ENTRY_SLOW_DEN,
            network_delay_ms: crate::network::ENTRY_DELAY_MS,
            network_propose_bps: crate::network::ENTRY_PROPOSE_BPS,
            // Row 8's handle limits at their entry's values (`handles::ENTRY`);
            // no rule set registers them before row 8.
            handle_min_tdh: 1_000,
            handle_claim_wait_ms: 2_592_000_000,
            handle_season_days: 30,
            handle_min_level: 6,
            // The market's keys at their entry's values (`market::ENTRY`).
            max_open_orders_per_maker: 1_000,
            max_order_ms: 365 * DAY_MS,
            // The model list starts without a panel.
            audit_ref_max: 0,
            // The paid channels' keys at their entry's values
            // (`ai_channels::ENTRY`); no rule set registers them yet.
            ch_min_deposit: 100_000_000_000_000_000,
            ch_max_deposit: 10_000_000_000_000_000_000,
            ch_min_lifetime: 3_600_000,
            ch_max_lifetime: 90 * DAY_MS,
            ch_grace: DAY_MS,
            gap_min_ms: 0,
            // Rule version 13's [13] keys at its entry's values (P61
            // "Ethereum input: rule version 13"), ethStart zero until the
            // cut sets it; rule set L registers none of them.
            eth_start: EthStart { number: 0, hash: [0; 32], timestamp: 0 },
            eth_min_age_ms: 720_000,
            eth_known_until: 1_799_971_200,
            eth_header_keep_ms: 604_800_000,
            eth_proof_keep_ms: 604_800_000,
            max_eth_step_bytes: 3_600,
            eth_input_frozen: 0,
            eth_chain_id: 1,
            eth_grid_blocks: 32,
            eth_attest_window: 8,
            eth_attest_items_max: 2,
            max_eth_lines: 0,
            eth_line_proof_ms: 3_600_000,
            eth_line_params: [crate::eth_lines::EthLineParam::ZERO; 32],
            outbox_value_register: 0,
            outbox_end_tries: 1,
            bridge_window_sec: 604_800,
            max_bridge_lines: 3,
            max_line_contracts: 1,
            #[cfg(feature = "test-clock")]
            gateway_trial: None,
            bridge_min_divisor: 1_000,
            bridge_line_keys: [crate::bridge::BridgeLineKey::ZERO; 8],
            bridge_contracts_keys: [crate::bridge::BridgeContractsKey::ZERO; 8],
            max_lien_ms: 0,
            lien_offer_ms: 0,
            min_refi_ms: 0,
            max_refi_ms: 0,
            approval_life_ms: 0,
            nft_bridges: [None; 3],
            max_nft_bridges: 0,
            nft_window_sec: 0,
            nft_return_wait_ms: 0,
            outbox_window_min_sec: 86_400,
            outbox_window_max_sec: 7_776_000,
            outbox_notice_max_sec: 7_776_000,
            outbox_open_register: 0,
            export_claim_window_ms: 2_592_000_000,
            delivery_open: 1,
            export_notice_min_sec: 86_400,
            max_rep_reads: 256,
            policy_fee_per_day: 10 * 10u128.pow(18),
            // The fee sponsors' keys at their entry's values
            // (`sponsor::ENTRY`).
            max_sponsor_ms: 31_536_000_000,
            sponsor_fail_strikes: 3,
            byte_ru: 0,
            state_ru_per_byte: 50,
            fee_resources: vec![
                (
                    1,
                    FeeResourceParams {
                        kind: KIND_BYTES,
                        section_id: SECTION_TXS,
                        target_per_slot: 8_192,
                        max_per_block: 15_760,
                        min_base_fee: 160_000_000_000_000,
                        change_denominator: 8,
                    },
                ),
                (
                    2,
                    FeeResourceParams {
                        kind: KIND_RU,
                        section_id: SECTION_TXS,
                        target_per_slot: 10_000_000,
                        max_per_block: 20_000_000,
                        min_base_fee: 1_600_000_000_000,
                        change_denominator: 8,
                    },
                ),
            ],
            // Rule set L's 250; rule version 1's is 1,000 (`Rules::v1`).
            system_work_bps: 250,
            system_chunk_items: 1_024,
            deadline_work_bps: 0,
            reclaim_items_max: 0,
            issuance_rule: 1,
            issuance_start_day: 20_769,
            proposer_share_bps: 5_000,
            vest_divisor: 91,
            vest_dust: 10u128.pow(18),
            fees_vest: false,
            payout_credit_fee: 24 * 10u128.pow(14),
            max_settle_credits: 16_384,
            off_roster_settle_days: 7,
            off_roster_work_bps: 1_350,
            vest_rule: 1,
            award_walk_days_max: 0,
            currency_asset: ids::asset_fake6529(),
            tdh_apply_from_ms: 7_200_000,
            randao_keep_ms: 7 * DAY_MS,
            body_retention_floor_days: 30,
            // Rule version 5's keys, which rule versions 1 to 4 and rule
            // set L don't register: the equality rule, and rule version
            // 5's other values, which nothing reads until an entry at rule
            // version 5 sets them (`schedule::RULE_V5_ENTRY`).
            tdh_agree_mode: 0,
            tdh_pending_days: 7,
            tdh_attest_items_max: 2,
            tdh_attest_keys_max: 4_096,
            tdh_floor_num: 3,
            tdh_floor_den: 4,
            ops: FIRST_SET.iter().map(|&c| (c, 1)).collect(),
            key_types: vec![1, 2],
            wallet_only_ops: WALLET_ONLY_V1.to_vec(),
            max_cosigners: 15,
            fee_modes: vec![3],
            pre_identity_fee_modes: vec![3],
            grantee_kinds: vec![GRANTEE_KEY],
            grantee_key_types: vec![1, 2],
            accept_modes: vec![ACCEPT_NONE],
            grant_flags: 0,
            grant_scopes: false,
            grant_ops: vec![code::PROFILE_REPLACE, code::RATING_SET],
            budget_kinds: vec![budget::REP, budget::NIC, budget::FEE],
            grant_fee_budget_required: true,
            grant_rating_budget_required: true,
            allowance_units: false,
            legacy_adoption: true,
            max_amount: SUPPLY_CAP,
            principal_zero_ops: [&[code::IDENTITY_CREATE][..], &crate::ops::ADDRESS_ACCOUNT_OPS].concat(),
            principal_zero_only_ops: vec![code::IDENTITY_CREATE],
            transfer_recipient_kinds: vec![crate::ops::RECIPIENT_PRINCIPAL, crate::ops::RECIPIENT_ADDRESS],
            transfer_memo: true,
            pending_credits: true,
            identity_extras: false,
            held_money: false,
            vote_take_back: false,
            payment_holds: false,
            wallet_cosign: false,
            champion_keys: false,
            escrow_read_strict: false,
            eth_approvals: false,
            wallet_delegates: false,
            amsterdam_headers: false,
            wallet_signer_ops: Vec::new(),
            fail_closed: false,
            merge_key_once: false,
            escrow_prize: false,
            held_transfers: false,
            control_rule: false,
            ptdh_classes: false,
            wallet_record_strict: false,
            mode2_no_rules: false,
            delay_cap: false,
            helpers_never_count: false,
            shared_cancels_wait: false,
            settle_start_bounded: false,
            handle_fixes: false,
            seat_unbind_admission: false,
            heirs: false,
            proposal_actions: false,
            champions: false,
            rule_set: RuleSet(RuleSetKind::L, 0),
            #[cfg(feature = "test-clock")]
            action_prefix: false,
            #[cfg(feature = "test-clock")]
            model_panel: None,
            #[cfg(feature = "test-clock")]
            nft_limits: None,
            price_table: PriceTable::L,
            control_since_ms: 0,
            actions_since_ms: 0,
            #[cfg(feature = "test-clock")]
            action_fixture: false,
        }
    }

    /// Whether a transaction signed under rule version `v` is accepted.
    pub fn accepts_rule_version(&self, v: u32) -> bool {
        self.min_tx_rule_version <= v && v <= self.version
    }

    /// Whether a merge's step 8 refuses a later entry signed by entry 0's
    /// own key, 0x010F naming it (rule version 11, proposed;
    /// `merge_key_once`). The flag alone: rule set L and no row before
    /// rule version 11 set it.
    pub fn merge_key_once(&self) -> bool {
        self.merge_key_once
    }

    /// Whether a helper key (a recovery contact, kind HELPER) never counts
    /// for a member wallet on a shared account's operation, in step 9's
    /// count of a member's keys (`envelope::shared_key_members`), the fee's
    /// fallback to a member and describe alike (P61 1.36, rule version 13;
    /// `member_helpers`). Before it a contact counts for its wallet on the
    /// four operations it may sign for that wallet (`wallet_rules::HELPER_OPS`),
    /// as rule version 10 shipped. The flag alone: rule set L and no row
    /// before rule version 13 set it.
    pub fn helpers_never_count_for_members(&self) -> bool {
        self.helpers_never_count
    }

    /// This rule set with `member_helpers::open` over its definition: rule
    /// version 13's helper rule, before the table holds its row. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_helpers_never_count(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::member_helpers::open(&mut d);
        self.define(&d);
        self
    }

    /// Whether a shared account's POLICY_CANCEL of kind 1 or 2 that counts
    /// a member with a wallet policy, by its STOP rule, needs a change of the
    /// cancel's kind waiting, not yet due, in the account's own record, else
    /// 0x1002 naming field 1, free, at step 9
    /// (`envelope::shared_cancel_waits`); whether its kind 4 cancel is
    /// refused there, 0x1002 naming field 2, free; and whether a kind 3
    /// cancel counts against the allowance of the member a short account's
    /// fee falls back to (`envelope::shared_wallet_counts`). P61 1.29 and
    /// 1.36, rule version 13, (`shared_cancels`).
    /// Before it such a cancel is admitted and, with nothing to cancel,
    /// charged, as rule version 10 shipped. The flag alone: rule set L and
    /// no row before rule version 13 set it.
    pub fn shared_cancels_need_waiting(&self) -> bool {
        self.shared_cancels_wait
    }

    /// This rule set with `shared_cancels::open` over its definition: rule
    /// version 13's shared cancel rule, before the table holds its row.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_shared_cancels_waiting(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::shared_cancels::open(&mut d);
        self.define(&d);
        self
    }

    /// This rule set with `merge_key_once::open` over its definition: rule
    /// version 11's one key a merge, before the table holds its row.
    /// Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_merge_key_once(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::merge_key_once::open(&mut d);
        self.define(&d);
        self
    }

    /// Whether fee mode 2 refuses a sponsor whose wallet has rules (rule
    /// version 12, `sponsor::open_mode2_no_rules`): the flag alone, so rule
    /// set L and no row before rule version 12 set it.
    pub fn mode2_no_rules(&self) -> bool {
        self.mode2_no_rules
    }

    /// This rule set with `sponsor::open_mode2_no_rules` over its
    /// definition: rule version 12's refusal of a sponsor with rules, before
    /// the table holds its row. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_mode2_no_rules(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::sponsor::open_mode2_no_rules(&mut d);
        self.define(&d);
        self
    }

    /// Whether 8.1's join rules run under this rule set: AUTH kinds 2 and
    /// 3 and check 6a's read of AuthSource, while the rule version in
    /// force is 2 or more and `currencyAsset` is $fake6529 (the network
    /// draft H, the draft rules lines 50215-50230, the reference's
    /// `join_rules`); AuthSource's writes are `auth_source_on`'s. So they
    /// stop at the switch (3.6): holders sign again for $6529.
    pub fn grant_join_open(&self) -> bool {
        self.version >= JOIN_RULE_VERSION && self.currency_asset == ids::asset_fake6529()
    }

    /// Whether every AUTH kind 1 and kind 2 that applies writes AuthSource,
    /// with the Ethereum block it names, and a fix seats a cluster by it
    /// (8.1): from rule version 2 on, under either
    /// currency, so across the switch too.
    pub fn auth_source_on(&self) -> bool {
        self.version >= JOIN_RULE_VERSION
    }

    /// Whether wallets can bind to identities under this rule set (5.7):
    /// its rule version registers maxWalletsPerIdentity (0x0613), as the one
    /// that opens IDENTITY_CREATE does (3.2: an [L] key is registered by the
    /// rule version that opens its feature). The [L] text of 8.1 and 8.3
    /// that reads an account through its bindings runs only then: the
    /// roster fix's first-day continuity, a NAMED key's activity moving
    /// with it, and a vote raising the bound principal's activity. Rule set
    /// L registers it at rule versions 1 to 3 and holds it at any other
    /// through `keys_in_force`'s rule version 1 keys; rule versions 1 to 4
    /// and the switch don't, and no binding exists under them.
    pub fn identities(&self) -> bool {
        self.keys_in_force().binary_search(&crate::params::MAX_WALLETS_PER_IDENTITY).is_ok()
    }

    /// Whether the rule set has native membership (1.14): its rule version
    /// registers rejoinWaitMs (0x061C), as rule version 6 does. Wallets then
    /// join and leave identities by signed operations alone; a binding
    /// moves no money and changes no validator account, and the binding
    /// step's passes have no unit. Rule set L does not register it and
    /// keeps 5.7; rule versions 1 to 5 don't either, and no binding exists
    /// under them.
    pub fn native_membership(&self) -> bool {
        self.keys_in_force().binary_search(&crate::params::REJOIN_WAIT_MS).is_ok()
    }

    /// Whether an address account reads through its wallet's binding in
    /// sections 7 and 8 and in 1.10's credits (5.7): everywhere but under
    /// native membership, where an address account is its own account
    /// whatever its wallet's binding (1.14). Rule versions 1 to 5 read the
    /// binding and find none; rule set L reads it.
    pub fn reads_through_bindings(&self) -> bool {
        !self.native_membership()
    }

    /// Whether the [L] text of 8.1 and 8.3 that acts through a bound
    /// wallet runs: the roster fix's first-day continuity, a NAMED key's
    /// activity moving with it, and a vote raising the bound principal's
    /// activity. Under identities (`identities`) without native
    /// membership: rule set L. Under native membership no principal holds
    /// a ValidatorAuth (AUTH check 6, 1.14), so they never apply.
    pub fn bound_validator_rules(&self) -> bool {
        self.identities() && !self.native_membership()
    }

    /// Whether the rule set holds `key` (`keys_in_force`): a feature's gate
    /// (versions.rs's module doc), never a rule version's number.
    pub fn holds_key(&self, key: u16) -> bool {
        self.keys_in_force().binary_search(&key).is_ok()
    }

    /// awardWalkDaysMax (0x090D, 7.5 at the reference)
    /// where the rule set holds it, else 0, no cap: the most due days one of
    /// the settle's walks takes, read at the walk's start. Row 6 registers
    /// it and its entry sets 7. A rule set holds it where its value is set:
    /// no entry sets an unregistered key and 3.2 holds a registered one to 1
    /// to 31, so rule versions 1 to 5 and rule set L hold 0 and their walks
    /// stay uncapped, and a test's rule set that puts the value in force
    /// holds it, as the reference's harness does (rv6.awardWalk). At a rule
    /// version its registry doesn't know, which reads rule version 1's keys
    /// alone, none.
    pub fn award_walk_days_max(&self) -> u16 {
        match self.registered() {
            [] => 0,
            _ => self.award_walk_days_max,
        }
    }

    /// Whether the identity import's gate applies (1.14): the rule set
    /// registers importFileHash (0x061B). Until the import has completed,
    /// step 9 refuses the gated transactions with 0x210D IMPORT_RUNNING.
    pub fn import_gate(&self) -> bool {
        self.keys_in_force().binary_search(&crate::params::IMPORT_FILE_HASH).is_ok()
    }

    /// Whether the rule set has waves (P61 1.15): it registers
    /// wavesImportFileHash (0x0660), as rule version 7 does. Every row-7
    /// rule that is not an operation's own is gated on it: RATING_SET's wave
    /// target at step 6, the waves gate (0x2507) at step 9, the rating
    /// scan's third matter and the waves import. Rule set L does not
    /// register it, and rule versions 1 to 6 don't either.
    pub fn waves(&self) -> bool {
        self.keys_in_force().binary_search(&crate::params::WAVES_IMPORT_FILE_HASH).is_ok()
    }

    /// Whether the proxy TDH operations take their own classes (rule
    /// version 12, `ptdh_classes`): for a wallet with its own rules
    /// PTDH_REVOKE is a revoke and PTDH_RATE EVERYDAY
    /// (`wallet_rules::wallet_op_in`), and under an identity policy
    /// PTDH_GRANT and PTDH_END_SET are MONEY (`Admitted::policy_class_in`).
    /// The flag alone: rule set L and no row before rule version 12 set it.
    pub fn ptdh_classes(&self) -> bool {
        self.ptdh_classes
    }

    /// This rule set with `ptdh_classes::open` over its definition: rule
    /// version 12's classes, before the table holds its row. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_ptdh_classes(mut self) -> Rules {
        let mut d = crate::versions::Definition::of(&self);
        crate::ptdh_classes::open(&mut d);
        self.define(&d);
        self
    }

    /// Whether the rule set has proxy TDH (P65, the pTDH row): it registers
    /// maxGranteesPerTx (0x0680). Every pTDH rule that is not one of its
    /// four operations' own is gated on it: VOTE_SET's and the vote scan's
    /// credit terms, RATING_SET's check 5, the rating scan's `used`, the
    /// binding upkeep, the grant scan and settle, and the step-9 gate
    /// (0x2811). No rule version before the pTDH row registers it.
    pub fn ptdh(&self) -> bool {
        self.keys_in_force().binary_search(&crate::params::MAX_GRANTEES_PER_TX).is_ok()
    }

    /// Whether the rule set has private groups (P61, "Private groups: rule
    /// version 17"): it accepts opType 0x0511 KEY_EPOCH_COMMIT
    /// (`private_groups::open`). The rule version registers no key, so key
    /// type 4, the key-epoch envelope (steps 5, 8 and 9), the waves gate
    /// on its wallet operations and the mempool's key-epoch slots are gated
    /// on this, never on a version number.
    pub fn private_groups(&self) -> bool {
        self.ops.iter().any(|&(c, _)| c == code::KEY_EPOCH_COMMIT)
    }

    /// Whether the rule set has created assets (catalogue F.1, rule version
    /// 12): it runs ASSET_CREATE. Where it does, BALANCE_TRANSFER also
    /// carries a created asset (`asset_ops::check_transfer_asset`), so one
    /// row opens both, and no definition field is added.
    pub fn assets(&self) -> bool {
        self.runs(code::ASSET_CREATE, 1)
    }

    /// Whether the rule set has pools (P61 "Pools", rule version 19): it
    /// runs POOL_SWAP, which `pools::open` opens with the other three, so
    /// its blocks run the clearing step after the market's. No definition
    /// field is added.
    pub fn pools(&self) -> bool {
        self.runs(code::POOL_SWAP, 1)
    }

    /// Whether the rule set has the 6529 NFT (catalogue NF1, rule version
    /// 12): it runs COLLECTION_CREATE, which opens with the other six.
    pub fn nft(&self) -> bool {
        self.runs(code::COLLECTION_CREATE, 1)
    }

    /// Whether the rule set holds NFT sends to addresses that never signed
    /// (catalogue NF1.4): it runs RECEIPT_ACCEPT, which
    /// `nft_held::open` opens with the rule. Its handlers, NFT_MINT's and
    /// NFT_TRANSFER's landing test and the queue item RECEIPT_END read it;
    /// no definition field is added.
    pub fn nft_held(&self) -> bool {
        self.runs(code::RECEIPT_ACCEPT, 1)
    }

    /// Whether the rule set has identity policies under native membership
    /// (P61 1.9, `multisig::open`): native membership (`native_membership`)
    /// with POLICY_SET in its definition. Every rule of the row that is not
    /// one of its four operations' own reads it: an identity's membership
    /// changes in its policy's POLICY class while a policy is in force
    /// (IDENTITY_REMOVE of another wallet, IDENTITY_JOIN), its first
    /// policy needs every bound wallet to sign, and every IDENTITY_REMOVE
    /// applies 1.9's unbinding rule. Rule set L runs POLICY_SET without
    /// native membership and keeps 1.9 as written; no row before the
    /// shared accounts row runs POLICY_SET.
    pub fn identity_policies(&self) -> bool {
        self.native_membership() && self.runs(crate::ops::code::POLICY_SET, 1)
    }

    /// Whether a transaction that finds a wallet's own rules where it reads
    /// an identity's or a shared account's policy is refused, never stops
    /// the block (rule version 11, proposed; `fail_closed`). The flag
    /// alone: the readers it governs exist under every rule set, and rule
    /// set L and no row before rule version 11 set it.
    pub fn fail_closed(&self) -> bool {
        self.fail_closed
    }

    /// Whether the rule set runs the identity control rule: identity
    /// policies (`identity_policies`) with the control row's definition
    /// (`control::open`). For an identity with no policy in force, a control
    /// change (IDENTITY_JOIN, IDENTITY_REMOVE of another wallet, a first
    /// POLICY_SET) signed by more than half of its senior wallets applies at
    /// once; signed by fewer, it waits memberChangeDelayMs and any senior
    /// wallet cancels it (POLICY_CANCEL kind 4). Rule set L and no row before
    /// the control row run it.
    pub fn control_rule(&self) -> bool {
        self.control_rule && self.identity_policies()
    }

    /// Whether a policy's DELAY node waits at most `maxProposalDelayHours`
    /// (rule version 12; P61 1.12; `delay_cap`): step 6 refuses a policy
    /// past it (`shared::Policy::check`), and 3.2 keeps `maxProposalMs` long
    /// enough for it. Row 12 runs it (`versions::FIRST_CHAIN`, its define
    /// calls `delay_cap::open`), and the rows before it and rule set L
    /// don't.
    pub fn delay_cap(&self) -> bool {
        self.delay_cap && self.identity_policies()
    }

    /// Whether IDENTITY_EXIT's and the keyed IDENTITY_MERGE's admission
    /// count the validator seat's reads (proposed for rule version 14;
    /// `seat_admission`): the definition's flag, read only where the seat
    /// runs (`validator_seat`). No row of the table sets it yet, so every
    /// rule version, 12's seat included, prices both as before.
    pub fn seat_unbind_admission(&self) -> bool {
        self.seat_unbind_admission && self.validator_seat()
    }

    /// Whether the rule set runs the identity's validator seat (rule
    /// version 12, `validator_seat`): it runs VALIDATOR_SEAT_SET,
    /// over identity policies. Then an identity with a policy names the
    /// account that may hold its cluster's seat, and native membership's
    /// unbinding deletes a seat whose account leaves or whose policy goes.
    /// Row 12 runs it (`versions::FIRST_CHAIN`, its define calls
    /// `validator_seat::open`), and the rows before it and rule set L
    /// don't.
    pub fn validator_seat(&self) -> bool {
        self.identity_policies() && self.runs(crate::ops::code::VALIDATOR_SEAT_SET, 1)
    }

    /// Whether the daily settle runs rule version 13's bounded start (P61
    /// 7.5, `settle_start`): its start writes only its walk's own records
    /// and keeps the award marks, the key bucket's unit reads a covered
    /// day's mark in a walk that started so, and the marks' clean-up runs
    /// as system work. The flag alone: rule set L and no row before rule
    /// version 13 set it.
    pub fn settle_start_bounded(&self) -> bool {
        self.settle_start_bounded
    }

    /// Whether the rule set has proposal mode on the first chain (P61 1.12,
    /// `proposals::open`): native membership with PROPOSAL_CREATE in its
    /// definition. The proposals row's rules that are not its three
    /// operations' own read it: the approvals a PROPOSAL_APPROVE carries
    /// (`proposals::max_approvals`) and the row's prices under `W1`.
    /// Rule set L runs PROPOSAL_CREATE without native membership and keeps
    /// 1.12 as written.
    pub fn proposals(&self) -> bool {
        self.native_membership() && self.runs_proposal_create()
    }

    /// Whether the definition runs PROPOSAL_CREATE: at opVersion 1, rule
    /// version 10's, or at opVersion 2, which proposal actions open as they
    /// retire opVersion 1 (`proposal_actions::open`).
    pub fn runs_proposal_create(&self) -> bool {
        self.runs(crate::ops::code::PROPOSAL_CREATE, 1)
            || self.runs(crate::ops::code::PROPOSAL_CREATE, crate::proposal_actions::CREATE_VERSION)
    }

    /// Whether shared account rule changes by proposal and member approvals
    /// run (rule version 15, proposed, `proposal_actions::open`): the
    /// definition's flag, under proposal mode. Every rule of the row that is
    /// not one of its three forms' own reads it: the gate key at step 9,
    /// principal zero for the forms at step 5, the class rows, the held
    /// keys, the safety approval and the marks at execution.
    pub fn proposal_actions(&self) -> bool {
        self.proposal_actions && self.proposals()
    }

    /// Whether a shared account's members that hold a wallet policy count
    /// by their own rule (rule version 10, the proposals section;
    /// `envelope::check_shared_signers`): every transaction of a shared
    /// account takes that one check, its members' wallet records read at
    /// step 9. Rule version 10's definition has it: the proposals row's
    /// operations over the wallet rules (`wallet_policies`). Its own
    /// predicate, which every caller reads, so a definition can later hold
    /// it as a flag of its own.
    pub fn shared_signers_by_wallet_rules(&self) -> bool {
        self.proposals() && self.wallet_policies()
    }

    /// Whether the rule set runs co-signing through a wallet's own rules
    /// (P61 "Co-signing through a wallet's own rules: rule version 17",
    /// `cosign`): its definition opens the section (`cosign::open`, whose
    /// row also registers walletCosignFromRuleVersion). Role 8 is open at
    /// step 5, and step 9's check for a shared account and for an identity
    /// with a policy on a governed or co-signed operation replaces rule
    /// version 10's member search (`shared_signers_by_wallet_rules`) and
    /// rule version 9's identity path. Rule versions up to 16 and rule set
    /// L run none of it.
    pub fn wallet_cosign_open(&self) -> bool {
        self.wallet_cosign
    }

    /// Whether a wallet bound to an identity with a policy may not set a
    /// delegation of a MONEY use case (1, 2, 3, 997) at principal zero
    /// (rule version 10, the safety audit's E29; chain-exec's
    /// `delegations::bound_set_refusal`): identity policies with proposals,
    /// PROPOSAL_CREATE at opVersion 1, which row 10 opens and no row before
    /// it runs. Derived, not a Definition field, so no row's digest moves.
    pub fn bound_delegations_governed(&self) -> bool {
        self.identity_policies() && self.runs_proposal_create()
    }

    /// Rule 8 separates identity creation from claiming a handle. Rule 21
    /// keeps that separation and replaces the seasoned TDH check.
    pub fn handle_limits(&self) -> bool {
        self.keys_in_force().binary_search(&crate::params::HANDLE_MIN_TDH).is_ok()
    }

    /// The schedule registers handleMinLevel when claims start using Level.
    pub fn level_handles(&self) -> bool {
        self.holds_key(crate::params::HANDLE_MIN_LEVEL)
    }

    /// Whether the rule set has the Ethereum input and reading by proof
    /// (P61 rule version 13): it runs EXTERNAL_CHECKPOINT_SUBMIT, which
    /// `eth_input::open` adds with EXTERNAL_INPUT_SUBMIT. One row opens both
    /// sections, so no definition field is added and no shipped digest
    /// moves. Every rule of the two sections that is not one of the two
    /// operations' own reads it: SystemItem kind 0x0004 ETH_HEAD_ATTEST
    /// (chain-exec `SystemItem::decode`), SYSTEM's order and count
    /// (chain-block `system_items`), the opening step at the entry that
    /// opens it, the head clean-up, the proposer's items and the node's
    /// attestations. Rule versions 1 to 12 and rule set L run none of it.
    pub fn eth_input(&self) -> bool {
        self.runs(code::EXTERNAL_CHECKPOINT_SUBMIT, 1)
    }

    /// Whether the rule set has the listed contracts on the Ethereum input
    /// (P61 1.24, "Listed contracts on the Ethereum input"):
    /// maxEthLines is in force, which only the entry of the row that
    /// registers `params::KEYS_ETHLINES` can set (to 32, 3.2's only value).
    /// The section adds no operation, so no definition field carries it and
    /// no shipped digest moves; `eth_lines::open` adds nothing. It needs the
    /// Ethereum input (`eth_input`): a rule set with it and without the
    /// input is invalid (`faults`). Every rule of the section reads it:
    /// SystemItem kind 0x0005 ETH_EVENTS, SYSTEM's order, a head's events
    /// root and check 2's rule 8, the delivery and its completion, 0x0D02's
    /// `line`, the opening of EthDeliver, the lines' keys at slot
    /// processing, the proposer's events and the keys' roots. Rule versions
    /// 1 to 17 and rule set L run none of it.
    pub fn eth_lines(&self) -> bool {
        self.max_eth_lines > 0
    }

    /// Whether the rule set has the bridge (P61 1.26, "Bridge"): it runs
    /// BRIDGE_LOCK, which `bridge::open` adds with BRIDGE_BURN and
    /// BRIDGE_REFUND. It needs the listed contracts (`eth_lines`), the
    /// outbox's keys and rule version 12's created assets (`assets`), whose
    /// BALANCE_TRANSFER carries a bridged asset: a rule set with it and
    /// without them is invalid (`faults`). Beside the three operations, it
    /// gates the bridge lines' keys at slot processing and the handlers of
    /// line roles 4 and 5. Rule versions 1 to 17 and rule set L run none of
    /// it.
    pub fn bridge(&self) -> bool {
        self.runs(code::BRIDGE_LOCK, 1)
    }

    /// ethAttestItemsMax where the rule set has the Ethereum input, else 0:
    /// no ETH_HEAD_ATTEST item before it (kind 0x0004 is 0x0410 there).
    pub fn eth_attest_items_max(&self) -> u16 {
        if self.eth_input() {
            self.eth_attest_items_max
        } else {
            0
        }
    }

    /// Whether the rule set has the 6529 NFT market (catalogue NF2, rule
    /// version 14): it runs ORDER_FILL, and so clears the block's held
    /// fills after its transactions.
    pub fn market(&self) -> bool {
        self.runs(code::ORDER_FILL, 1)
    }

    /// Whether the rule set has the 6529 NFT's content changes (rule
    /// version 18, `content::open`): it runs CONTENT_SET, which opens with
    /// the other three. WORK_CREATE then admits the PROPOSE mode with its
    /// EDIT power (`nft_ops::Open::of`); no definition field is added.
    pub fn content(&self) -> bool {
        self.runs(code::CONTENT_SET, 1)
    }

    /// Whether the rule set has submission edits (P61, "Submission edits:
    /// rule version 17"): it runs SUBMISSION_EDIT, which
    /// `submission_edit::open` adds. It needs rule version 7's decisions
    /// (`waves`): a rule set with it and without them is invalid
    /// (`faults`). Rule versions 1 to 16 and rule set L run none of it.
    pub fn submission_edit(&self) -> bool {
        self.runs(code::SUBMISSION_EDIT, 1)
    }

    /// Whether the rule set has curation (P61 "Curation", proposed): it
    /// runs CURATION_CREATE, which `curation::open` adds with the other
    /// three. It needs rule version 7's waves and decisions (`waves`), and
    /// the four go together: a rule set otherwise is invalid
    /// (`curation::faults`). Rule set L runs none of it, and no row before
    /// `curation::RULE_VERSION`'s.
    pub fn curation(&self) -> bool {
        self.runs(code::CURATION_CREATE, 1)
    }

    /// Whether the rule set has the network account (P61 "The network
    /// account and the Main Stage", rule version 19, proposed): it runs
    /// PROPOSAL_EXECUTE at opVersion 2, which `network::open` adds with the
    /// other two NETWORK forms. Derived, not a Definition field, so no row's
    /// digest moves. Every rule of the section that is not one of the three
    /// forms' own reads it: the main-stage pair's body type at step 1, the
    /// NETWORK form's signer rule at step 5, principal zero for the forms,
    /// the shared pair's refusal with NETWORK, and the keys' rules. Rule
    /// versions 1 to 18 and rule set L run none of it.
    pub fn network(&self) -> bool {
        self.runs(code::PROPOSAL_EXECUTE, crate::network::OP_VERSION)
    }

    /// Select the original operation codecs without confusing their signing
    /// domain with the private clock. Admission still checks the definition.
    pub(crate) fn first_codec(net: &B32, version: u32) -> bool {
        #[cfg(feature = "test-clock")]
        if *net == crate::actions::NET && joint_version(version) == 19 {
            return true;
        }
        let _ = version;
        *net == crate::ids::NETWORK_ID_CHAIN_1
    }

    // A historical store may have been opened on the older rehearsal
    // which shares this fixture network. Select by the calendar and full
    // definition, never by the network word alone.
    fn uses_joint_codes(&self) -> bool {
        #[cfg(feature = "test-clock")]
        if self.network_id == crate::actions::NET {
            return self.joint_shape();
        }
        self.network_id == crate::ids::NETWORK_ID_CHAIN_1
    }

    pub(crate) fn allowance2_net(net: &B32) -> bool {
        cfg!(feature = "test-clock")
            && *net
                == [
                    211, 128, 200, 76, 24, 71, 187, 186, 93, 157, 30, 40, 159, 177, 242, 198, 131, 193, 66, 193, 54,
                    133, 90, 215, 130, 207, 43, 5, 236, 6, 132, 25,
                ]
    }
    /// This rule set's rule version as the rules that name row 19 or the
    /// switch by number read it (`joint_version`).
    pub fn joint_version(&self) -> u32 {
        joint_version(self.version)
    }
    /// This predicate is also used while applying the five entry parameters.
    pub(crate) fn joint_shape(&self) -> bool {
        #[cfg(feature = "test-clock")]
        if self.network_id == crate::actions::NET {
            let prior = self.action_prefix
                && crate::actions::predecessor(self.version)
                && crate::versions::definition(self.version).is_some_and(|d| d.held_by(self));
            return (prior || crate::actions::shape(self)) && !self.rule_set.is_l() && self.rule_set.log_keys() == 0;
        }
        {
            #[cfg(any(test, feature = "test-clock"))]
            if self.rule_set.log_keys() != 0 {
                return false;
            }
        }
        if crate::actions::candidate(self.version) {
            return !self.rule_set.is_l() && crate::actions::shape(self);
        }
        matches!(self.joint_version(), 19 | 20)
            && self.network_id == crate::ids::NETWORK_ID_CHAIN_1
            && !self.rule_set.is_l()
            && crate::versions::definition(self.version).is_some_and(|d| d.held_by(self))
    }
    /// Rule 20 can issue one-way NETWORK instructions while using the
    /// current currency. Later rows must select this authority explicitly.
    pub fn outbound_authorizations(&self) -> bool {
        crate::versions::allows_outbound(self.version)
            && self.joint_version() == 19
            && self.currency_asset == ids::asset_fake6529()
            && self.joint_19()
    }

    pub fn joint_19(&self) -> bool {
        self.joint_shape()
            && self.deadline_work_bps == 3000
            && (1..=self.system_chunk_items).contains(&u32::from(self.reclaim_items_max))
            && self.pools()
            && self.pool_create_fee == 0
            && (1..=1_000_000).contains(&self.min_liquidity)
            && self.gap_min_ms >= 10 * u64::from(self.slot_ms)
            && self.max_allowance_ms == crate::r19_assets::MAX_ALLOWANCE_MS
            && (1..=16).contains(&self.max_batch_fills)
            && (86400000..=315360000000).contains(&self.endow_holder_age_ms)
            && (86400000..=31536000000).contains(&self.endow_draw_gap_ms)
            && (1..=10000).contains(&self.endow_draw_bps)
            && (2..=64).contains(&self.max_mirrors)
            && (1..=32).contains(&self.max_attest_slots)
            && (0..=2048).contains(&self.max_attest_body_bytes)
            && (0..=16).contains(&self.max_script_deps)
            && (1..=40).contains(&self.max_machine_transitions)
            && (2..=20).contains(&self.max_machine_states)
            && (3_072..=98_304).contains(&self.max_script_bytes)
            && (3_072..=3_145_728).contains(&self.max_library_bytes)
            && (1..=16).contains(&self.max_grants_per_unit)
            && (86_400_000..=315_360_000_000).contains(&self.max_grant_ms)
            && (3_600_000..=315_360_000_000).contains(&self.max_lock_ms)
            && self.standing_max_seats == 64
            && self.standing_min_days == 7
            && self.standing_notice_days == 1
            && self.standing_notice_max_days == 7
            && self.standing_notice_bytes_per_day == 68719476736
            && self.standing_claim_window_days == 30
            && self.standing_max_nodes == 16
            && self.standing_window_days == 1
            && self.standing_swap_days == 2
            && self.max_participants == 4096
            && self.store_audit_days == 14
            && self.store_join_openings == 2
            && self.store_audit_openings == 1
            && self.store_seed_keep_days == 64
            && self.store_min_bytes == 1048576
            && self.store_max_bytes == 2199023255552
            && self.store_move_min_days == 1
            && self.max_attesters == 16
            && self.store_reveal_share_bps == 1000
            && self.standing_seed_lead_ms == 7200000
            && (1..=32).contains(&self.max_set_members)
            && (!self.runs(0x144b, 1)
                || (self.max_slots_per_work <= 16
                    && self.max_recipes_per_work > 0
                    && (1..=8).contains(&self.max_recipe_inputs)
                    && (1..=4).contains(&self.max_recipe_outputs)
                    && (1..=16).contains(&self.max_citations)))
            && (86_400_000..=315_360_000_000).contains(&self.custody_max_ms)
            && match self.joint_version() {
                19 => self.currency_asset == crate::ids::asset_fake6529(),
                20 => self.currency_asset == crate::ids::asset_6529() && joint_version(self.min_tx_rule_version) == 20,
                _ => false,
            }
    }
    pub fn joint_entry() -> Vec<crate::params::Param> {
        let mut keys = crate::network::entry_params();
        keys.extend(vec![
            (0x0654, crate::r19_assets::MAX_ALLOWANCE_MS.to_be_bytes().to_vec()),
            (0x0D01, 64u16.to_be_bytes().to_vec()),
            (0x0D02, 7u16.to_be_bytes().to_vec()),
            (0x0D03, 1u16.to_be_bytes().to_vec()),
            (0x0D04, 7u16.to_be_bytes().to_vec()),
            (0x0D05, 68719476736u64.to_be_bytes().to_vec()),
            (0x0D06, 30u16.to_be_bytes().to_vec()),
            (0x0D09, 16u8.to_be_bytes().to_vec()),
            (0x0D0A, 1u8.to_be_bytes().to_vec()),
            (0x0D0B, 2u8.to_be_bytes().to_vec()),
            (0x0D0C, 4096u16.to_be_bytes().to_vec()),
            (0x0D0D, 14u8.to_be_bytes().to_vec()),
            (0x0D0E, 2u8.to_be_bytes().to_vec()),
            (0x0D0F, 1u8.to_be_bytes().to_vec()),
            (0x0D11, 64u16.to_be_bytes().to_vec()),
            (0x0D12, 1048576u64.to_be_bytes().to_vec()),
            (0x0D13, 2199023255552u64.to_be_bytes().to_vec()),
            (0x0D14, 1u8.to_be_bytes().to_vec()),
            (0x0D16, 16u8.to_be_bytes().to_vec()),
            (0x0D17, 1000u16.to_be_bytes().to_vec()),
            (0x0D18, 7200000u64.to_be_bytes().to_vec()),
            (0x1027, vec![16]),
            (0x1032, 24_576u32.to_be_bytes().to_vec()),
            (0x1033, 2_097_152u32.to_be_bytes().to_vec()),
            (0x1040, vec![8]),
            (0x1041, 157_680_000_000u64.to_be_bytes().to_vec()),
            (0x1042, 126_230_400_000u64.to_be_bytes().to_vec()),
            (0x1068, vec![16]),
        ]);
        keys.extend(crate::pools::entry_params());
        keys.push((0x0803, 3000u16.to_be_bytes().to_vec()));
        keys.push((0x0804, 41u16.to_be_bytes().to_vec()));
        keys.push((0x0b6f, 300_000u64.to_be_bytes().to_vec()));
        keys.push((0x1069, vec![0, 0, 0, 8, 11, 239, 192, 0]));
        keys.sort_by_key(|p| p.0);
        keys.sort_by_key(|p| p.0);
        keys.push((0x1030, vec![16]));
        keys.push((0x1031, vec![32]));
        keys.push((0x1034, vec![8]));
        keys.push((0x1035, vec![4, 0]));
        keys.push((0x1036, vec![16]));
        keys.push((0x1039, vec![8]));
        keys.push((0x103b, vec![3, 232]));
        keys.push((0x103c, vec![0, 0, 0, 0, 154, 126, 200, 0]));
        keys.push((0x103d, vec![0, 0, 0, 1, 207, 124, 88, 0]));
        keys.sort_by_key(|p| p.0);
        keys.push((0x1048, vec![8]));
        keys.push((0x1049, vec![16]));
        keys.push((0x104a, vec![8]));
        keys.push((0x104b, vec![4]));
        keys.push((0x104d, vec![8]));
        keys.sort_by_key(|p| p.0);
        keys
    }

    pub(crate) fn set_net(net: &B32) -> bool {
        cfg!(feature = "test-clock")
            && *net
                == [
                    207, 190, 237, 46, 130, 82, 118, 193, 68, 58, 215, 182, 113, 173, 63, 23, 193, 79, 173, 229, 39,
                    54, 81, 215, 184, 49, 135, 80, 196, 218, 127, 196,
                ]
    }
    pub fn private_set(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::set_net(&self.network_id)
            && (1..=32).contains(&self.max_set_members)
            && self.joint_version() == 19
            && self.direct_valid()
    }
    pub(crate) fn identity_class_net(net: &B32) -> bool {
        cfg!(feature = "test-clock")
            && *net
                == [
                    93, 18, 105, 143, 166, 222, 231, 205, 93, 133, 35, 34, 237, 229, 75, 157, 164, 41, 33, 150, 88,
                    229, 84, 105, 56, 166, 96, 252, 66, 34, 231, 240,
                ]
    }
    pub(crate) fn pool_book_net(net: &B32) -> bool {
        cfg!(feature = "test-clock")
            && *net
                == [
                    151, 174, 23, 173, 57, 126, 200, 121, 144, 19, 212, 5, 90, 147, 0, 168, 252, 99, 77, 128, 218, 210,
                    219, 153, 54, 130, 69, 132, 6, 153, 153, 73,
                ]
    }
    pub fn private_pool(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::pool_book_net(&self.network_id) && self.valid_book()
    }
    pub fn private_identity_class(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::identity_class_net(&self.network_id) && self.private_book()
    }
    pub(crate) fn book_net(net: &B32) -> bool {
        Self::identity_class_net(net)
            || cfg!(feature = "test-clock")
                && *net
                    == [
                        97, 66, 250, 62, 58, 246, 109, 240, 140, 80, 245, 31, 172, 72, 8, 86, 30, 114, 212, 139, 47,
                        241, 212, 237, 60, 68, 83, 146, 85, 110, 44, 145,
                    ]
    }
    pub fn private_book(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::book_net(&self.network_id) && self.valid_book()
    }
    fn valid_book(&self) -> bool {
        #[cfg(feature = "test-clock")]
        {
            (Self::book_net(&self.network_id) || Self::pool_book_net(&self.network_id))
                && self.display_shape()
                && (1..=16).contains(&self.max_grants_per_unit)
                && (86_400_000..=315_360_000_000).contains(&self.max_grant_ms)
                && match self.joint_version() {
                    19 => self.currency_asset == crate::ids::asset_fake6529(),
                    20 => {
                        self.currency_asset == crate::ids::asset_6529() && joint_version(self.min_tx_rule_version) == 20
                    }
                    _ => false,
                }
        }
        #[cfg(not(feature = "test-clock"))]
        {
            false
        }
    }
    pub(crate) fn allowance_net(net: &B32) -> bool {
        Self::allowance2_net(net)
            || cfg!(feature = "test-clock")
                && *net
                    == [
                        99, 72, 71, 166, 35, 146, 141, 182, 18, 133, 98, 146, 36, 218, 148, 132, 203, 205, 47, 88, 196,
                        20, 71, 217, 202, 241, 199, 107, 113, 22, 4, 9,
                    ]
    }
    pub(crate) fn orders3_net(net: &B32) -> bool {
        cfg!(feature = "test-clock")
            && *net
                == [
                    158, 134, 5, 50, 69, 128, 197, 165, 106, 49, 189, 197, 75, 228, 31, 178, 14, 200, 103, 42, 94, 168,
                    159, 160, 44, 82, 242, 175, 77, 86, 88, 171,
                ]
    }
    pub(crate) fn orders_net(net: &B32) -> bool {
        Self::orders3_net(net)
            || cfg!(feature = "test-clock")
                && *net
                    == [
                        60, 51, 46, 74, 14, 23, 74, 72, 3, 9, 115, 39, 52, 41, 134, 38, 23, 71, 175, 82, 94, 201, 123,
                        146, 28, 222, 252, 45, 159, 254, 224, 132,
                    ]
    }
    fn direct_valid(&self) -> bool {
        #[cfg(feature = "test-clock")]
        {
            self.direct_shape()
                && match self.joint_version() {
                    19 => self.currency_asset == crate::ids::asset_fake6529(),
                    20 => {
                        Self::allowance2_net(&self.network_id)
                            && self.currency_asset == crate::ids::asset_6529()
                            && joint_version(self.min_tx_rule_version) == 20
                    }
                    _ => false,
                }
        }
        #[cfg(not(feature = "test-clock"))]
        {
            false
        }
    }
    pub fn direct_allowances2(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::allowance2_net(&self.network_id) && self.direct_allowances()
    }
    pub fn direct_allowances(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::allowance_net(&self.network_id)
            && self.max_allowance_ms == crate::r19_assets::MAX_ALLOWANCE_MS
            && self.direct_valid()
    }
    pub fn direct_orders3(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::orders3_net(&self.network_id) && self.direct_orders()
    }
    pub fn direct_orders(&self) -> bool {
        if self.joint_19() {
            return true;
        }
        Self::orders_net(&self.network_id) && self.max_batch_fills == 16 && self.direct_valid()
    }

    /// DISPLAY-only successor of row 18. No extended profile or new grants at the switch.
    pub fn private_display(&self) -> bool {
        #[cfg(feature = "test-clock")]
        {
            !Self::book_net(&self.network_id)
                && !Self::pool_book_net(&self.network_id)
                && self.display_shape()
                && self.max_grants_per_unit == 8
                && self.max_grant_ms == 157_680_000_000
                && match self.joint_version() {
                    19 => self.currency_asset == crate::ids::asset_fake6529(),
                    20 => {
                        self.currency_asset == crate::ids::asset_6529() && joint_version(self.min_tx_rule_version) == 20
                    }
                    _ => false,
                }
        }
        #[cfg(not(feature = "test-clock"))]
        {
            false
        }
    }

    /// The isolated full rehearsal only. Always closed on the normal build.
    pub fn private_full_19(&self) -> bool {
        #[cfg(any(test, feature = "test-clock"))]
        {
            self.draft_matches(true)
        }
        #[cfg(not(any(test, feature = "test-clock")))]
        {
            false
        }
    }

    /// Only the complete offline payment fixture. Nothing on a release clock.
    pub fn private_ticket_payments(&self) -> bool {
        #[cfg(feature = "test-clock")]
        {
            use crate::actions::agent_grants::{profile, Profile};
            profile(self) == Some(Profile::Paid)
        }
        #[cfg(not(feature = "test-clock"))]
        {
            false
        }
    }

    /// The isolated base rehearsal, excluding the extended operation rows.
    pub fn private_base_19(&self) -> bool {
        #[cfg(any(test, feature = "test-clock"))]
        {
            self.draft_matches(false)
        }
        #[cfg(not(any(test, feature = "test-clock")))]
        {
            false
        }
    }

    pub fn runs(&self, op_type: u16, op_version: u16) -> bool {
        self.ops.contains(&(op_type, op_version))
    }

    /// Step 1's test (P61 1.3): the rule set runs the operation at this
    /// opVersion, and, for DECISION_EXPORT and DELIVERY_JOB_FUND, the two
    /// that start something, deliveryOpen is not 0 (1.31: "while it is 0,
    /// step 1 refuses DECISION_EXPORT and DELIVERY_JOB_FUND with 0x0107, as
    /// for an operation no rule version defines"). The exits,
    /// DELIVERY_FEE_CLAIM and DELIVERY_JOB_SETTLE, are accepted whatever
    /// its value.
    pub fn accepts_op(&self, op_type: u16, op_version: u16) -> bool {
        use crate::{champion_governance::rotation, champion_lifecycle as ch};
        if crate::beyond::VERSIONS.contains(&(op_type, op_version)) {
            return crate::actions::active(self) && self.runs(op_type, op_version);
        }
        if (op_type, op_version) == rotation::FORM
            || op_type == ch::ACT && matches!(op_version, ch::PERSONAL_ACT_VERSION | ch::VOTED_ACT_VERSION)
        {
            if !self.joint_19()
                || !self.champions()
                || !self.champion_keys()
                || !self.runs(op_type, op_version)
                || self.runs(op_type, 1)
                || self.runs(op_type, 2)
                || self.principal_zero_ops.contains(&op_type)
                || self.principal_zero_only_ops.contains(&op_type)
            {
                return false;
            }
            let rotation = op_type == crate::champion_governance::RESHARE;
            if self.wallet_only_ops.contains(&op_type) != rotation || self.grant_ops.contains(&op_type) == rotation {
                return false;
            }
            let price = if rotation {
                crate::work::authority::rotation_base(self)
            } else if op_version == ch::PERSONAL_ACT_VERSION {
                crate::work::authority::act_base(self)
            } else {
                ch::voted::base(self)
            };
            return price.is_some_and(|amount| amount != 0 && amount <= self.max_tx_work);
        }
        if (op_type, op_version) == (0x110d, 2) {
            return self.runs(op_type, op_version) && self.joint_19() && self.champions();
        }
        if op_type == crate::mixed::MIXED_REQUEST {
            return op_version == crate::mixed::VERSION && self.runs(op_type, op_version) && self.joint_19();
        }
        if !self.runs(op_type, op_version) {
            return false;
        }
        if crate::actions::HIGH_FILLS.contains(&(op_type, op_version)) {
            return crate::actions::active(self);
        }
        // Retain the signed types. Without a beacon neither operation can
        // start, so refuse both at step 1 before collecting a fee.
        if matches!(op_type, crate::nft_works::SEED_TERMS_SET | crate::nft_works::SEED_FINALIZE)
            && !crate::nft_works::seed::available(self)
        {
            return false;
        }
        if crate::actions::direct(op_type) && !self.private_full_19() {
            return op_version == 1
                && (crate::actions::active(self) || crate::r19_bridge::prior_mirror_exit(op_type, self));
        }
        if op_type == crate::champion_anchor::CODE {
            return op_version == 1 && crate::champion_anchor::enabled(self);
        }
        if op_type == crate::champion_governance::finding::CODE {
            return op_version == 1
                && self.joint_19()
                && self.champions()
                && crate::champion_anchor::enabled(self)
                && self.joint_quotes().is_some()
                && self.max_merged_aliases <= 8
                && self.wallet_only_ops.contains(&op_type)
                && !self.grant_ops.contains(&op_type)
                && !self.principal_zero_ops.contains(&op_type)
                && !self.principal_zero_only_ops.contains(&op_type);
        }
        if crate::binding_release::FORMS.contains(&(op_type, op_version)) {
            return crate::binding_release::enabled(self);
        }
        if matches!(self.joint_version(), 19 | 20) && self.uses_joint_codes() {
            if crate::pools::OPS.contains(&op_type) {
                return op_version == 1 && self.joint_19();
            }
            if crate::wallet_delegates::OPS.contains(&op_type) {
                return self.joint_19() && op_version == 1 && self.wallet_delegates();
            }
            if crate::champion_keys::OPS.contains(&op_type) {
                return self.joint_19() && op_version == 1 && self.champion_keys() && self.champions();
            }
            if op_type == code::CURATION_POST_SET {
                return op_version == 1 && crate::curation::joint_posts(self);
            }
            if crate::network::OPS.contains(&(op_type, op_version)) {
                return self.joint_19() && self.network();
            }
        }
        if self.uses_joint_codes()
            && matches!(self.joint_version(), 19 | 20)
            && crate::versions::JOINT_OPS.contains(&(op_type, op_version))
        {
            return self.joint_19();
        }
        if (op_type, op_version) == (crate::r19_bridge::REFUND, 2) {
            return crate::r19_bridge::delivery_profile(self);
        }
        if op_version == 2 && matches!(op_type, 0x1405 | 0x1440 | 0x1441) {
            return self.private_pool();
        }
        if (op_type, op_version) == (crate::ops::code::CLASS_ADD, 2) {
            return crate::nft_rights::declarations_enabled(self);
        }
        if crate::devnet::row(op_type).is_some() || crate::champion_keys::OPS.contains(&op_type) {
            return self.private_full_19()
                || (matches!(op_type, 0x0906..=0x0908) && self.direct_allowances())
                || (matches!(op_type, 0x1420 | 0x1421) && self.direct_orders())
                || (op_type == crate::nft_rights::SET && self.private_set())
                || (matches!(op_type, crate::nft_rights::GRANT | crate::nft_rights::END)
                    && (self.private_display() || self.private_book()));
        }
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l()
            && self.rule_set.log_keys() == 0
            && (self.pools()
                || self.wallet_delegates()
                || self.network()
                || self.runs(crate::ops::code::CURATION_POST_SET, 1))
            && !(self.private_base_19() || self.private_full_19() || self.joint_19())
        {
            return false;
        }
        self.delivery_open != 0 || !crate::delivery::STARTS.contains(&op_type)
    }

    /// Whether the rule set has the decision export and the delivery jobs
    /// (P61 1.31): it runs DELIVERY_FEE_CLAIM, which `delivery::open` adds
    /// with the other three. deliveryOpen gates only the two that start
    /// something (`accepts_op`). Rule versions 1 to 17 and rule set L run
    /// none of it.
    pub fn delivery(&self) -> bool {
        self.runs(code::DELIVERY_FEE_CLAIM, 1)
    }

    /// Whether the rule set has rules on any wallet (rule version 9,
    /// proposed, `wallet_rules::open`): POLICY_SET at opVersion 2 in its
    /// definition. Every rule of the row that is not one of its operations'
    /// own reads it: co-signers and NEW_SIGNER entries behind a wallet with
    /// principal zero at step 5, step 8's comparison of entry 0 with `keyId`
    /// only for a wallet with no policy, and step 9's wallet signers. No row
    /// before it runs POLICY_SET at opVersion 2.
    pub fn wallet_policies(&self) -> bool {
        self.runs(crate::ops::code::POLICY_SET, crate::wallet_rules::OP_VERSION_2)
    }

    /// Whether the rule set delays large payments (P61, "Delayed large
    /// payments: rule version 17"): its definition opens PAYMENT_HOLD
    /// (`holds::open`, which sets `payment_holds` with it), under wallet
    /// rules. Every rule of the section reads it: a wallet's window, holds
    /// and safety tips at step 9, the stop-change wait, PendingStarters,
    /// and the Receivable checks' price.
    pub fn payments_held(&self) -> bool {
        self.payment_holds && self.runs(crate::holds::PAYMENT_HOLD, 1) && self.wallet_policies()
    }

    /// Body section `id`'s cap; all zero for a section the rule version
    /// does not define.
    pub fn section_cap(&self, id: u16) -> SectionCap {
        usize::from(id).checked_sub(1).and_then(|i| self.section_caps.get(i)).copied().unwrap_or_default()
    }

    /// The fee resource of `kind` for body section `section`, with its id.
    pub fn fee_resource(&self, kind: u8, section: u16) -> Option<(u8, FeeResourceParams)> {
        self.fee_resources.iter().find(|(_, r)| (r.kind, r.section_id) == (kind, section)).copied()
    }

    /// TXS's RU maximum, `sectionCap.6`'s `maxRu`: 20,000,000 in rule
    /// version 1.
    pub fn txs_max_ru(&self) -> u64 {
        self.section_cap(SECTION_TXS).max_ru
    }

    /// The system work budget (5.1): `systemWorkBps x` TXS's RU maximum /
    /// 10,000, 2,000,000 RU in rule version 1 (draft I; rule set L's
    /// 500,000). It is at most TXS's RU maximum, since `rule_faults` holds
    /// systemWorkBps (0x0801) to at most 10,000.
    ///
    /// Assumption: past that cap, which no valid rule set reaches, a
    /// budget past a u64 saturates at u64::MAX rather than wrapping, and a
    /// debug build stops on it. It stays a u64, not an Option, since
    /// chain-exec's system work and chain-econ's tests take it as one.
    pub fn system_work_ru(&self) -> u64 {
        let ru = u128::from(self.system_work_bps) * u128::from(self.txs_max_ru()) / 10_000;
        debug_assert!(ru <= u128::from(u64::MAX), "a system budget past a u64: systemWorkBps above 10,000");
        u64::try_from(ru).unwrap_or(u64::MAX)
    }

    /// 8.1's `maxCandidates`, the candidate list's bound, computed from the
    /// rule set: the accounts whose lease ran at the fix
    /// before, or that joined since. Those that authorized within `leaseMs`
    /// and a day are at most AUTH's `maxItems` a block in that window's
    /// slots; those whose keys voted within it at most one roster of
    /// `maxRosterKeys` a day it spans, and one more. 308,484 at launch: 8 x
    /// 23,040 + 9 x 13,796. AUTH's check 12 refuses a join past it
    /// (0x2C1B AUTH_LIST_FULL).
    pub fn max_candidates(&self) -> u64 {
        let window = u128::from(self.lease_ms) + u128::from(DAY_MS);
        let slots = window.div_ceil(u128::from(self.slot_ms.max(1)));
        let days = window.div_ceil(u128::from(DAY_MS));
        let n = u128::from(self.section_cap(SECTION_AUTH).max_items) * slots
            + (days + 1) * u128::from(self.max_roster_keys);
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    /// FAULTS' `maxBytes` (sectionCap.5, 2.4): 4,096 in rule version 1,
    /// whose 3.2 fixes it (`rule_faults`).
    pub fn faults_bytes(&self) -> u64 {
        u64::from(self.section_cap(SECTION_FAULTS).max_bytes)
    }

    /// The keys a kind-3 FAULTS item registers at most (8.5): as many
    /// ForeignKeyRegs as one item of FAULTS' bytes holds, 24 at 4,096. The
    /// reference's `max_registrations`.
    pub fn max_registrations(&self) -> u64 {
        use crate::consensus::{PART_FIXED, REGISTRATION_BYTES};
        self.faults_bytes().saturating_sub(PART_FIXED) / REGISTRATION_BYTES
    }

    /// A kind-4 item's data at most (8.5): FAULTS' bytes less the item's 6
    /// fixed, and at most the 4,080 an EvidencePart value holds; 4,080 at
    /// the launch values. The reference's `part_bytes`.
    pub fn part_bytes(&self) -> u64 {
        use crate::consensus::{PART_DATA_MAX, PART_FIXED};
        self.faults_bytes().saturating_sub(PART_FIXED).min(u64::from(PART_DATA_MAX))
    }

    /// A slot's seats, `ceil(maxRosterKeys / slotsPerEpoch)`: as many keys
    /// as one slot's committees hold on any fork, 1,725 at the launch
    /// values. It is 8.5 check 2's bound on a description's signers, bits
    /// and foreign keys (`max_signers`), under the rule values in force at
    /// the vote's slot, and 3.2's seats rule reads it.
    pub fn seats(&self) -> u64 {
        u64::from(self.max_roster_keys).div_ceil(u64::from(self.slots_per_epoch.max(1)))
    }

    /// 8.5's largest description, in bytes: a bitmap over the roster
    /// limit, key K with a count above 1, and `seats - 1` foreign keys,
    /// `18 + ceil(maxRosterKeys / 8) + 34 x (seats - 1)`.
    pub fn largest_description_bytes(&self) -> i128 {
        let (bits, seats) = ((i128::from(self.max_roster_keys) + 7) / 8, self.seats() as i128);
        (4 + bits) + (4 + 6) + (4 + 34 * (seats - 1))
    }

    /// 8.5's largest valid EvidenceBundle, in bytes: one vote of key K with
    /// a count above 1 and `seats - 1` foreign keys, the other native,
    /// `seats` signers every count above 1, and the `seats - 1` keys'
    /// registrations. 355,726 at the launch values, 22 chunks; 384,566 at
    /// 3.2's seats edge of 14,920 keys, 24 chunks (the reference's
    /// `bundle_max_bytes`).
    pub fn largest_bundle_bytes(&self) -> i128 {
        let (bits, seats) = ((i128::from(self.max_roster_keys) + 7) / 8, self.seats() as i128);
        let native = (4 + bits) + (4 + 6 * seats) + 4;
        4 + 32 + (152 + 96 + 4 + self.largest_description_bytes()) + (152 + 96 + 4 + native) + 4 + 164 * (seats - 1)
    }

    /// The LapseBits chunks the candidate list spans at `maxCandidates`,
    /// 32,000 list indices a chunk (8.1): 10 at launch.
    pub fn lapse_chunks(&self) -> u64 {
        self.max_candidates().div_ceil(LAPSE_CHUNK)
    }

    /// A day's system budget (3.2): `systemWorkBps` of TXS's RU maximum, a
    /// block in every slot.
    pub fn system_day_budget(&self) -> u128 {
        u128::from(self.system_work_ru()) * u128::from(DAY_MS / u64::from(self.slot_ms.max(1)))
    }

    /// 3.2's system-budget rule (the reference; the reference's
    /// `schedule.worst_system_day`): the system work that must end within
    /// its day on the worst day the rule set allows, in RU, at rule version
    /// 1's prices whatever the rule set's are. Three parts:
    /// - the settle, 7.5's walk of one day after a walk of one day at
    ///   `maxRosterKeys` seats, each churned every day by key or by
    ///   account, whichever costs more (`roster_walk`, `seat_walk`);
    /// - a class-S raise over the whole roster at its worst unit, which
    ///   reads its fault's window however late it runs (8.5):
    ///   `faultWindowDays + 1` rosters, as many KeyDays, the KeyAuth and 2
    ///   an account, `2(w + 1) + 1 + 2 x accounts` reads, naming at most
    ///   `1 + (faultWindowDays + 1) / 3` accounts, or 12 where identities
    ///   can move keys (a rule set that registers `maxWalletsPerIdentity`);
    ///   a bar (`faultExclusionFrom` 2) reads 1 more, and with exclusion on
    ///   8.1's hooks add 2 reads an account and one a bar. Its writes are
    ///   outside RU, as every system step's are (5.4);
    /// - 8.1's lapse sweep, first in every block at its cap
    ///   (`sweep_day_work`).
    ///
    /// The roster scan and 7.5's best-effort walk of the off-roster list
    /// are left out, allowed to lag. Returns the total and its parts.
    pub fn worst_system_day(&self) -> (u128, SystemDay) {
        // Rule version 1's prices whatever the rule set's (3.2).
        let read = crate::work::Prices::for_3_2_system_rules().read();
        let fr = |old, compute| crate::work::from_reads(old, compute, read);
        let k = u128::from(self.max_roster_keys);
        let settle = self.roster_walk(1, None);
        let w = u64::from(self.fault_window_days);
        // Identities move keys only where bindings follow the TDH day (rule
        // set L): under native membership no principal holds a
        // ValidatorAuth, so a raise names rule version 5's accounts (1.14).
        let moves_keys = self.registered().contains(&crate::params::MAX_WALLETS_PER_IDENTITY)
            && !self.registered().contains(&crate::params::REJOIN_WAIT_MS);
        let accounts = if moves_keys { 12 } else { 1 + (w + 1) / 3 };
        let (mut reads, mut writes) = (2 * (w + 1) + 1 + 2 * accounts, 1 + accounts);
        let bar = u64::from(self.fault_exclusion_from == 2);
        if bar == 1 {
            (reads, writes) = (reads + 1, writes + 7);
        }
        if self.fault_exclusion_from > 0 || self.safety_exclusion == 1 {
            (reads, writes) = (reads + 2 * accounts + bar, writes + accounts + bar);
        }
        let unit = fr(1_500, 0) + reads * read;
        let raise = k * u128::from(unit);
        let sweep = self.sweep_day_work();
        let scan = k * u128::from(fr(3_000, 1_500) + fr(1_000, 0));
        let day = SystemDay {
            settle,
            raise,
            sweep,
            raise_unit: RaiseUnit { accounts, reads, writes, work: unit },
            scan_outside_the_rule: scan,
        };
        (settle + raise + sweep, day)
    }

    /// 7.5's walk at its worst, a seat of the roster (the reference's
    /// `schedule.seat_walk`): a walk of `days` days
    /// after a walk of `prev` days (`days` when `None`), every seat churned
    /// each day, at rule version 1's prices, the seat at the larger of two
    /// kinds of churn:
    /// - key churn: one account holds the seat and names a new key each
    ///   day: its turn and its own bucket paying, a fold into the own
    ///   bucket for each key the walk before left, and each day's key
    ///   bucket paying, 120,900 RU a day after a day at launch;
    /// - account churn: each day's key is another account's, perhaps one
    ///   rejoining from the off-roster list: each account of the walk
    ///   before a turn, its old key's fold and its leave for the
    ///   off-roster list, its own bucket unsettled; each day's a turn, its
    ///   key bucket paying and its own bucket paying a rejoin's vesting
    ///   balance, 143,100 RU.
    ///
    /// The closed form (7.4) pays a rejoin's pending days, and in a walk of
    /// several days every bucket's days after its last award, at a flat
    /// `CLOSED_FORM` of compute. A walk's range ends at its last day's end,
    /// so a walk takes no third account a seat.
    pub fn seat_walk(&self, days: u64, prev: Option<u64>) -> SeatWalk {
        let prices = crate::work::Prices::for_3_2_system_rules();
        let fr = |old, compute| crate::work::from_reads(old, compute, prices.read());
        let prev = prev.unwrap_or(days);
        let (acc, mut fold, leave) = (fr(2_000, 0), fr(4_000, 0), fr(1_000, 0));
        let mut pays = fr(3_500, 500) + fr(500, 0) + fr(1_500, 0);
        let mut closed = CLOSED_FORM;
        if self.is_linear() {
            // 7.4 under vestRule 2 (rule version 3): a paying bucket reads
            // its VestEntries, a fold the folded bucket's and its
            // destination's, and a run of days takes the linear range's
            // price.
            let vest = prices.vest_read() + VEST_COMPUTE;
            pays += vest;
            fold += 2 * vest;
            closed = LINEAR_RANGE;
        }
        let many = days > 1;
        let key_churn = acc + pays + prev * fold + days * pays + closed * (1 + if many { days } else { 0 });
        let account_churn =
            prev * (acc + fold + leave) + days * (acc + 2 * pays) + closed * if many { 2 * days } else { days };
        SeatWalk { key_churn, account_churn, seat: key_churn.max(account_churn) }
    }

    /// 7.5's W(L) (the reference's `schedule.roster_walk`): a walk of
    /// `days` days of the settle's list at its worst after a walk of
    /// `prev` days (`days` when `None`): `maxRosterKeys` seats at
    /// `seat_walk`'s work, and each of the walk's blocks, about `days` days
    /// of them, reading the shared records and resuming a turn, and each
    /// further day's DaySplits. One day after one day is the worst day's
    /// settle.
    pub fn roster_walk(&self, days: u64, prev: Option<u64>) -> u128 {
        let read = crate::work::Prices::for_3_2_system_rules().read();
        let fr = |old, compute| crate::work::from_reads(old, compute, read);
        let (acc, chunk) = (fr(2_000, 0), fr(2_500, 0));
        let k = u128::from(self.max_roster_keys);
        let blocks = u128::from(DAY_MS / u64::from(self.slot_ms.max(1))) * u128::from(days);
        k * u128::from(self.seat_walk(days, prev).seat)
            + blocks * u128::from(chunk + acc)
            + blocks * u128::from(days.saturating_sub(1)) * u128::from(fr(500, 0))
    }

    /// 8.1's lapse sweep's steps a block at most, AUTH's `maxItems` + 1, so
    /// a block that reaches only lapsed marks removes one more than AUTH
    /// can join.
    pub fn sweep_cap(&self) -> u64 {
        u64::from(self.section_cap(SECTION_AUTH).max_items) + 1
    }

    /// The sweep's most work in a day (8.1, 3.2), which 3.2's
    /// 70% rule counts: `sweep_cap` steps a block, each reaching a mark and
    /// removing, a LapseBits chunk read in each block, and each chunk once
    /// more for each of the two passes a day can hold, at rule version 1's
    /// prices: 394,346,000 RU at launch, 6.8% of the day.
    pub fn sweep_day_work(&self) -> u128 {
        use crate::work::from_reads;
        let read = crate::work::Prices::for_3_2_system_rules().read();
        let slots = u128::from(DAY_MS / u64::from(self.slot_ms.max(1)));
        let step = u128::from(from_reads(500, 0, read) + from_reads(1_500, 0, read));
        let chunk = u128::from(from_reads(500, 0, read));
        slots * (u128::from(self.sweep_cap()) * step + chunk) + 2 * u128::from(self.lapse_chunks()) * chunk
    }

    /// 7.5's best-effort walk's share of a block's system budget,
    /// `offRosterWorkBps` of it (the reference's `settle.off_roster_share`):
    /// `offRosterWorkBps x systemWorkBps x maxRu / 10,000 / 10,000`, the
    /// two divisions in that order, as chain-econ's
    /// `daily::off_roster_share` rounds it for the walk itself; chain-tx
    /// reads it for 3.2's commit rule alone. The product is below 2^96.
    ///
    /// Assumption: `None`, a share past a u64, never comes from a valid
    /// rule set: `rule_faults` holds `offRosterWorkBps` (0x090B) to 1 to
    /// 10,000 and `systemWorkBps` (0x0801) to at most 10,000, so the share
    /// is at most `maxRu`. It is refused, as chain-econ refuses it, not
    /// wrapped or saturated.
    pub fn off_roster_share(&self) -> Option<u64> {
        let ru = u128::from(self.section_cap(SECTION_TXS).max_ru);
        let share = u128::from(self.off_roster_work_bps) * u128::from(self.system_work_bps) * ru / 10_000 / 10_000;
        u64::try_from(share).ok()
    }

    /// The least `systemWorkBps`, in steps of 100, at which the worst day
    /// is at most 70% of the day's system budget: 3.2's table and its rule
    /// use this one function. `None` past 10,000.
    pub fn least_system_work_bps(&self) -> Option<u16> {
        (100..=10_000).step_by(100).find(|bps| {
            let r = Rules { system_work_bps: *bps, ..self.clone() };
            r.worst_system_day().0 * 10 <= r.system_day_budget() * 7
        })
    }

    /// 8.3's bound on the records a block's system work writes in rule
    /// version 1, whose commit is outside RU (5.4; the reference's
    /// `schedule.system_commit_records`):
    /// `systemChunkItems` units of the settle or the deletion, at the 13 a
    /// settle unit writes at most; the class-S raise's and the roster
    /// scan's units the block's system budget holds, each its first and as
    /// many more as fit, at their writes; 8.1's lapse sweep at its cap, 4
    /// records a removal, each LapseBits chunk once and LapseSweep once
    /// (47 at launch); 7.5's best-effort walk at its share, its units at
    /// most `systemChunkItems`, every one but the last a removal of 6 and
    /// the last a settle of 8, and OffRosterWalk once (123); 8.1's
    /// renewals' marks, a LapseBits chunk each (10); and the 11 records a
    /// block's steps share. 13,805 at launch. The later rows' parts follow
    /// (`SystemCommit`); under rule version 10 the queue, the pTDH row's
    /// steps and MERGE_WORK each count by their own rule, as the reference
    /// does and, for the queue, draft D (P61 3.2,
    /// 1.32, 1.38): 23,591 at row 10. From rule version 12 the fence
    /// cursor's chunk where the rule set runs the validator seat, and the
    /// writes the steps make at no RU (`NO_RU_WRITES`), as the reference
    /// counts them (P61 3.2): 23,676 at row 12. From
    /// rule version 13 the joint count instead (`commit_joint`, P61 3.2 at
    /// the reference), 8,015 at row 12's entry values, its opening
    /// block's two slot-processing records left out as the reference's
    /// count leaves them (8,017 with them, `commit_joint::FIGURES`).
    pub fn system_commit_records(&self) -> (u64, SystemCommit) {
        use crate::work::from_reads;
        // From rule version 13 the joint count (P61 3.2 in
        // draft J, `commit_joint`), as the reference's
        // `schedule.system_commit_records` calls it, its opening block's two
        // records left out (`joint_commit_records` with `opening` counts
        // them), at a rule version this crate knows whose rule set holds
        // awardWalkDaysMax, which the count reads; any other counts as before.
        let joint = self.version >= crate::commit_joint::JOINT_FROM
            && (crate::params::is_known_version(self.version)
                || self.private_full_19()
                || self.private_base_19()
                || self.private_display()
                || self.private_pool()
                || self.private_book()
                || self.private_set()
                || self.direct_allowances2())
            && self.registered().contains(&crate::params::AWARD_WALK_DAYS_MAX);
        if joint {
            let (total, j) = crate::commit_joint::joint_commit_records(self, false);
            let parts = SystemCommit {
                chunked: 0,
                raise: 0,
                scan: 0,
                sweep: j.sweep,
                off_roster: 0,
                renewal_marks: j.renewal_marks,
                shared: j.shared,
                rating_scan: 0,
                queue: 0,
                membership_day: j.membership_day,
                import: j.import,
                attest_clean_up: 0,
                ptdh: 0,
                vote_scan: 0,
                fence_cursor: j.fence_cursor,
                merge_work: 0,
                no_ru_writes: j.no_ru,
                free: j.free,
                fill: j.fill,
                opening: j.opening,
            };
            return (total, parts);
        }
        // The steps' prices are rule version 1's whatever the rule set's,
        // as the worst day's (`worst_system_day`).
        let p = crate::work::Prices::for_3_2_system_rules();
        let read = p.read();
        let budget = self.system_work_ru();
        let chunked = u64::from(self.system_chunk_items) * UNIT_WRITES_SETTLE.max(UNIT_WRITES_DELETION);
        let unit = self.worst_system_day().1.raise_unit;
        let raise = (1 + budget / unit.work.max(1)) * unit.writes;
        let step = from_reads(3_000, 1_500, read) + from_reads(1_000, 0, read);
        let scan = (1 + budget / step) * UNIT_WRITES_SCAN;
        let sweep = self.sweep_cap() * 4 + self.lapse_chunks() + 1;
        // The best-effort walk: its units start while its work is below its
        // share, at most systemChunkItems; a unit costs at least an
        // account's turn, and one that settles a turn and a paying bucket,
        // so the records are most when every unit but the last removes.
        // A share past a u64, which no valid rule set gives
        // (`off_roster_share`), starts every unit systemChunkItems allows.
        let chunk_items = u64::from(self.system_chunk_items);
        let units = self
            .off_roster_share()
            .map_or(chunk_items, |share| chunk_items.min(1 + share / from_reads(2_000, 0, read)));
        // 7.4 under vestRule 2 (rule version 3): the walk's settling unit
        // writes its VestEntries too, and a settle's start ForfeitEntries, one
        // shared record more. A settle unit's VestEntries write keeps it
        // within its 13.
        let linear = u64::from(self.is_linear());
        let off_roster = units * UNIT_WRITES_OFF_ROSTER_REMOVAL + UNIT_WRITES_OFF_ROSTER_SETTLE + linear + 1;
        let renewal_marks = self.lapse_chunks();
        let shared = BLOCK_SHARED_WRITES + linear;
        // 1.14: rule version 6 adds, each at its first unit, which always
        // runs (5.6, 4.4), and the units the block's system budget holds at
        // its prices: the rating scan's reductions of 8 records, the
        // queue's items, HANDLE_COOLDOWN_END's 3 records or GRANT_END's 21,
        // whichever is more, the day's membership record and its deletion
        // of day N - 7's, and the import's importRecordsPerBlock (the
        // reference's `schedule.system_commit_records` and prices.py's
        // V6_RATING_REDUCED, V6_HANDLE_COOLDOWN_END and V6_GRANT_END). All
        // four under one gate, the rule set holding importRecordsPerBlock.
        let (rating_scan, queue, membership_day, import, attest_clean_up) =
            if self.registered().contains(&crate::params::IMPORT_RECORDS_PER_BLOCK) {
                let (cooldown_end, grant_end) = (p.v6_handle_cooldown_end(), p.v6_grant_end());
                let queue = ((1 + budget / cooldown_end) * 3).max((1 + budget / grant_end) * 21);
                let clean_up = match self.registers_v5() {
                    true => (1 + budget / (4 * read + 4 * p.commit())) * 4 + 3,
                    false => 0,
                };
                let import = u64::from(self.import_records_per_block);
                ((1 + budget / p.v6_rating_reduced()) * 8, queue, 2, import, clean_up)
            } else {
                (0, 0, 0, 0, 0)
            };
        // From rule version 10, with the MERGE_WORK step, the queue counts by
        // its own rule (3.2, `queue_part`) over the kinds that run under its
        // rule version, whatever the gate above, as the reference sets it
        // after 1.14's parts where its rule version is 10 or later and it
        // runs the merges. Every rule set that runs the step holds
        // importRecordsPerBlock too: native membership and the key come in
        // one row (row 6's `KEYS_ROW6`), and rule set L runs no merges.
        let merge_step = crate::merges::runs_step(self);
        let queue = match self.version >= QUEUE_OWN_RULE_VERSION && merge_step {
            true => {
                let cap = u64::from(self.system_chunk_items);
                queue_part(p, budget, cap, self.version, self.identity_extras)
            }
            false => queue,
        };
        // 3.2 and 1.38: the pTDH row's grant scan and settle, and the rating
        // scan beside them, each at the most records its own rule writes in
        // one block (the reference's `ptdh.commit_parts`).
        let (rating_scan, ptdh) = match self.ptdh() {
            true => {
                let own = crate::work::ptdh::exact_parts(p, budget);
                (own.rating_scan, own.grant_scan + own.settle)
            }
            false => (rating_scan, 0),
        };
        let vote_scan = match self.registered().contains(&crate::params::WAVES_IMPORT_FILE_HASH) {
            true => (1 + budget / (7 * read + 5_000)) * 8 + 3,
            false => 0,
        };
        // Rule version 12's fence cursor, while it runs: its writes and its
        // own record a block (the reference's `fenceCursor`).
        let fence_cursor = match self.validator_seat() {
            true => u64::from(crate::validator_seat::FENCE_CHUNK_WRITES) + 1,
            false => 0,
        };
        // 1.32: MERGE_WORK's worst block, the step holding half the budget.
        let merge_work = match merge_step {
            true => crate::merges::commit::part(read, budget),
            false => 0,
        };
        // 3.2 from rule version 12: the writes the steps make at no RU, each
        // at its most in one block (`NO_RU_WRITES`), by the rule version
        // alone, as the reference counts them.
        let no_ru_writes = match self.version >= NO_RU_WRITES_FROM {
            true => NO_RU_WRITES.iter().map(|&(_, n)| n).sum::<u64>(),
            false => 0,
        };
        let parts = SystemCommit {
            chunked,
            raise,
            scan,
            sweep,
            off_roster,
            renewal_marks,
            shared,
            rating_scan,
            queue,
            membership_day,
            import,
            attest_clean_up,
            ptdh,
            vote_scan,
            fence_cursor,
            merge_work,
            no_ru_writes,
            free: 0,
            fill: 0,
            opening: 0,
        };
        let total = chunked + raise + scan + sweep + off_roster + renewal_marks + shared;
        let rows = rating_scan + queue + membership_day + import + attest_clean_up + ptdh + vote_scan + merge_work;
        ((total + rows + fence_cursor).saturating_add(no_ru_writes), parts)
    }

    /// The most writes a block the fence cursor may take at this rule
    /// set's values (rule version 12): 3.2's commit rule's
    /// headroom over the block's other system records
    /// (`system_commit_records` without the cursor's part), less the
    /// cursor's own record, at most `FENCE_COMMIT_CAP` (the reference's
    /// `consensus.fence_commit_writes`). The pinned `FENCE_CHUNK_WRITES` is
    /// never above it, as the commit rule, which counts the cursor's part,
    /// holds; under `FENCE_WRITES_FLOOR` the rule set faults.
    pub fn fence_commit_writes(&self) -> u64 {
        let limit = u128::from(self.vote_deadline_ms) * 1_000_000 * u128::from(COMMIT_SHARE_BPS)
            / (u128::from(COMMIT_NS_MAX) * 10_000);
        let (total, parts) = self.system_commit_records();
        let others = u128::from(total - parts.fence_cursor);
        let room = limit.saturating_sub(1).saturating_sub(others);
        u64::try_from(room.min(u128::from(crate::validator_seat::FENCE_COMMIT_CAP))).unwrap_or(0)
    }

    /// The least `maxTxWork` under the identity control rule at this rule
    /// set's prices and `stateRuPerByte`: the worst control change's step-9
    /// bound (`work::control_worst_bound`), 4,691,412 + 4,356 x
    /// stateRuPerByte under rule version 6's table. From rule version 19 it
    /// counts the co-signers' Receivables and a delegate's entry for each
    /// signer (`work::control_worst_delegates`).
    pub fn control_min_max_tx_work(&self) -> u64 {
        crate::work::control_worst_bound(self.prices(), u64::from(self.state_ru_per_byte))
            + crate::work::control_worst_delegates(self)
    }

    /// The least `maxTxWork` under the proposals row (P61 1.12, 3.2): the
    /// row's worst PROPOSAL_APPROVE at this rule set's prices and
    /// `stateRuPerByte` (`proposals::worst_approve`); under `W1`,
    /// 4,916,428 + 19,596 x stateRuPerByte.
    pub fn proposals_min_max_tx_work(&self) -> u64 {
        crate::proposals::worst_approve(self)
    }

    /// The least `maxTxWork` under the [7] keys at this rule set's
    /// `stateRuPerByte` (3.2): 5,870,000, or the worst SETTLEMENT_REQUEST's
    /// 5,790,164 + 1,509 x stateRuPerByte where that is more.
    pub fn row7_min_max_tx_work(&self) -> u64 {
        let at = ROW7_MIN_TX_WORK_BASE + ROW7_MIN_TX_WORK_PER_STATE_RU * u64::from(self.state_ru_per_byte);
        ROW7_MIN_MAX_TX_WORK.max(at)
    }

    /// proposerWindowEpochs P when the rule set's rule version registers
    /// it, else 0 (8.2, D180): above 0, most slots draw over the keys whose
    /// votes the chain included lately, every fourth epoch's first slot is
    /// a roster slot, and epoch processing keeps the window's Participation
    /// records (8.4 step 3).
    pub fn proposer_window(&self) -> u16 {
        if self.registered().contains(&crate::params::KEYS_V3[0]) {
            self.proposer_window_epochs
        } else {
            0
        }
    }

    /// backupDelayMs when the rule set's rule version registers it, else 0
    /// (8.2 from rule version 4): above 0, each slot has a backup maker,
    /// which header field 6 may name, and fork choice boosts its block only
    /// from `backupDelayMs - blockSendMs` (8.8); 0, no backup.
    pub fn backup_delay(&self) -> u32 {
        if self.registered().contains(&crate::params::BACKUP_DELAY_MS) {
            self.backup_delay_ms
        } else {
            0
        }
    }

    /// Whether this rule set's rule version registers rule version 5's
    /// keys (`params::KEYS_V5`): rule version 5 and the switch after it.
    fn registers_v5(&self) -> bool {
        self.registered().contains(&crate::params::TDH_AGREE_MODE)
    }

    /// tdhAgreeMode as the rule set reads it: its value where the rule
    /// set's rule version registers 0x0A04, else 0, the equality rule of
    /// 2.8 step 7 that rule versions 1 to 4 run. 1: a TDH day applies by
    /// the chain's attestations past the bar (8.10), and the node's own
    /// result never holds or invalidates a block.
    pub fn tdh_agree_mode(&self) -> u8 {
        if self.registers_v5() {
            self.tdh_agree_mode
        } else {
            0
        }
    }

    /// tdhPendingDays where the rule set's rule version registers it, else
    /// 0: no attestation is taken before rule version 5.
    pub fn tdh_pending_days(&self) -> u16 {
        if self.registers_v5() {
            self.tdh_pending_days
        } else {
            0
        }
    }

    /// tdhAttestItemsMax where the rule set's rule version registers it,
    /// else 0: before rule version 5 a block carries no TDH_ATTEST item
    /// (SystemItem kind 2 is unknown there, 0x0410 as today).
    pub fn tdh_attest_items_max(&self) -> u16 {
        if self.registers_v5() {
            self.tdh_attest_items_max
        } else {
            0
        }
    }

    /// tdhAttestKeysMax where the rule set's rule version registers it,
    /// else 0.
    pub fn tdh_attest_keys_max(&self) -> u16 {
        if self.registers_v5() {
            self.tdh_attest_keys_max
        } else {
            0
        }
    }

    /// The bar's floor, (tdhFloorNum, tdhFloorDen): 3/4 at rule version
    /// 5's entry. Read only under tdhAgreeMode 1.
    pub fn tdh_floor(&self) -> (u16, u16) {
        (self.tdh_floor_num, self.tdh_floor_den)
    }

    /// The boost window's end, ms after a slot's start (8.8):
    /// `floor(voteDeadlineMs x proposerBoostWindowBps / 10,000)`.
    pub fn boost_window_ms(&self) -> u64 {
        u64::from(self.vote_deadline_ms) * u64::from(self.proposer_boost_window_bps) / 10_000
    }

    /// Whether the rule set vests linearly: `vestRule` 2 (7.4, rule version
    /// 3, D181). A rule set whose rule version doesn't register vestRule
    /// holds 1.
    pub fn is_linear(&self) -> bool {
        self.vest_rule == 2
    }

    /// vestRule as the rule set reads it (3.3, 7.4): its value where this
    /// rule set's rule version registers 0x090C, else 1, rule version 1's
    /// release. A value an earlier rule version set stays in the field and
    /// is ignored, as `proposer_window` and `backup_delay` read theirs. The
    /// schedule's checks read it (`rule_faults`, `Schedule::check`);
    /// execution reads the field, as a test rule set of rule set L may set
    /// it without registering it.
    pub fn vest_rule(&self) -> u16 {
        if self.registered().contains(&crate::params::KEYS_V3[1]) {
            self.vest_rule
        } else {
            1
        }
    }

    /// 7.5's best-effort walk's unit at rule version 1's prices (the
    /// reference's `schedule.off_roster_unit`, `settle.off_unit_estimate`):
    /// an account's turn, its own bucket paying by a default route, and the
    /// closed form, 53,800 RU; under vestRule 2 its VestEntries read and the
    /// linear range in place of the closed form, 59,500 (7.4, the network
    /// draft K).
    pub fn off_roster_unit(&self) -> u64 {
        let prices = crate::work::Prices::for_3_2_system_rules();
        let fr = |old, compute| crate::work::from_reads(old, compute, prices.read());
        let unit = fr(2_000, 0) + fr(3_500, 500) + fr(500, 0) + fr(1_500, 0);
        if self.is_linear() {
            unit + prices.vest_read() + VEST_COMPUTE + LINEAR_RANGE
        } else {
            unit + CLOSED_FORM
        }
    }

    /// The best-effort walk's accounts a day when every block leaves it its
    /// share: a block in every slot, its share over its unit (the
    /// reference's `schedule.off_roster_rate`), `(DAY_MS / slotMs) x share
    /// / unit`. 19,361 at rule version 3's entry. `None` where the share is
    /// (`off_roster_share`).
    pub fn off_roster_rate(&self) -> Option<u128> {
        let slots = u128::from(DAY_MS / u64::from(self.slot_ms.max(1)));
        Some(slots * u128::from(self.off_roster_share()?) / u128::from(self.off_roster_unit()))
    }

    /// The must-end work of a day of the roster's whole churn with no
    /// class-S raise: the worst day less its raise (the reference's
    /// `schedule.churn_day_work`). The churn can come every day; a raise
    /// follows a class-S incident.
    pub fn churn_day_work(&self) -> u128 {
        let (total, day) = self.worst_system_day();
        total - day.raise
    }

    /// The walk's accounts on a day whose must-end work is `work`: its
    /// share of the room that work leaves, over its unit (the reference's
    /// `schedule.off_roster_rate_at`, 8.9's budget model). 0 when the work
    /// takes the whole day.
    pub fn off_roster_rate_at(&self, work: u128) -> u128 {
        let room = self.system_day_budget().saturating_sub(work);
        room * u128::from(self.off_roster_work_bps) / 10_000 / u128::from(self.off_roster_unit())
    }

    /// 8.3's worst commit time of a block's system writes, in ns, at the
    /// bench's upper 14.3 us a record (`COMMIT_NS_MAX`): 197,411,500 ns at
    /// launch (the reference's `system_commit_ns`).
    pub fn system_commit_ns(&self) -> u64 {
        self.system_commit_records().0.saturating_mul(COMMIT_NS_MAX)
    }

    /// 3.2's commit rule: a block's system commit at most 2% of the vote
    /// deadline, in integer ns (the reference's `commit_rule_holds`).
    pub fn commit_rule_holds(&self) -> bool {
        u128::from(self.system_commit_ns()) * 10_000
            <= u128::from(self.vote_deadline_ms) * 1_000_000 * u128::from(COMMIT_SHARE_BPS)
    }

    /// The largest `systemChunkItems` at which 3.2's commit rule holds, the
    /// rule set's other values kept: 1,791 at launch. From rule
    /// version 13 the joint count leaves `systemChunkItems` out (it only
    /// lowers what the chunked steps run), so there the answer is the
    /// key's top or none.
    pub fn most_system_chunk_items(&self) -> u32 {
        let ok = |n: u32| Rules { system_chunk_items: n, ..self.clone() }.commit_rule_holds();
        let (mut lo, mut hi) = (0u32, u32::MAX);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if ok(mid) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// An epoch's length, `slotMs x slotsPerEpoch`.
    pub fn epoch_ms(&self) -> u64 {
        u64::from(self.slot_ms) * u64::from(self.slots_per_epoch)
    }

    /// Whether the rule set keeps every rule of CHAIN-SPEC 3.2 but the entry
    /// floor, which `Schedule::new` holds (`entry_floor_faults`): `faults`
    /// finds none.
    pub fn values_valid(&self) -> bool {
        self.faults().is_empty()
    }

    /// The rules of CHAIN-SPEC 3.2 this rule set breaks, but the entry floor,
    /// which `Schedule::new` holds (`entry_floor_faults`), in the order and
    /// words of the reference's `check_rule_set` under its rule version,
    /// then `1 <= minTxRuleVersion <=` the rule version (the reference
    /// checks it with the entry). The [L] keys' rules apply where the rule
    /// set holds those keys (`later_key_faults`, `keys_in_force`): under rule
    /// set L at any rule version, and under none of the first chain's rule
    /// versions 1 to 4 or the switch. Empty when the rule set is valid. A rule set
    /// with `slotsPerEpoch` 0 reports that alone. issuanceStartDay's rule
    /// relates entries (3.4 rule 6), so `Schedule::check` holds it.
    pub fn faults(&self) -> Vec<String> {
        self.rule_faults(false)
    }

    /// For vectors' own clocks only, never a node's: `faults` without 3.2's
    /// system-budget and commit rules, which read a day's slots and the
    /// launch's system work (the reference's `check_rule_set(...,
    /// test_only=True)`). No release or list can carry
    /// such a clock. Built only under `cfg(test)` or the `test-clock`
    /// feature, which dev-dependencies and one tool, chain-fuzz, turn on;
    /// no release package reaches chain-fuzz, and CI's normal build leaves
    /// it out (`cargo check --workspace --exclude chain-fuzz`).
    /// `Schedule::new`, `faults`, `faults_after_entry_0` and `values_valid`
    /// never reach it.
    /// Rule set L, vector-only, is checked this way too, as the
    /// reference's harness checks it (`Schedule::new_l`): `faults` holds it
    /// to both rules, as `check_rule_set` does.
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn faults_test_only(&self) -> Vec<String> {
        self.rule_faults(true)
    }

    /// `faults`, for the rule set of any schedule entry. The argument is
    /// no longer read: issuanceStartDay's rule is 3.4 rule 6 in
    /// draft M, which relates an entry to the one before it and to
    /// currencyAsset, and `Schedule::check` holds it. Kept for its callers.
    pub fn faults_after_entry_0(&self, _entry_0_issuance_start_day: Option<u32>) -> Vec<String> {
        self.rule_faults(false)
    }

    /// 3.2's floor a schedule holds at each of its entries, beside the rule
    /// set's own rules (the reference's
    /// `entry_floor_faults`, which `Schedule.check` adds after
    /// `check_rule_set`'s faults and before paramsHash): randaoKeepMs at
    /// least 604,800,000, 7 days, at every entry from rule version 1, rule
    /// set L's included; below it a node does not start. `Schedule::new`
    /// holds it at each entry, `faults` doesn't. The reference's other entry
    /// floor, the worst PROPOSAL_APPROVE within maxTxWork, stays among
    /// `faults`, where rule version 10 shipped it; a schedule's verdict is
    /// the same either way. Empty when the entry meets it.
    pub fn entry_floor_faults(&self) -> Vec<String> {
        if self.randao_keep_ms < 7 * DAY_MS {
            vec!["randaoKeepMs at least 604,800,000, 7 days (3.2)".to_string()]
        } else {
            Vec::new()
        }
    }

    fn rule_faults(&self, test_only: bool) -> Vec<String> {
        // 3.3: a key this rule set's rule version doesn't register keeps
        // the value an earlier entry gave it, and the rule set ignores it:
        // its rules, the budget and commit rules' linear costs among them,
        // read vestRule as 1 (`vest_rule`).
        if self.vest_rule != self.vest_rule() {
            return Rules { vest_rule: self.vest_rule(), ..self.clone() }.rule_faults(test_only);
        }
        // 3.2 (the draft rules lines 38214-38218, the
        // reference's check_rule_set): a rule set with slotsPerEpoch 0 or
        // slotMs 0 is refused for that alone, before any rule that divides
        // by them. A slotMs that is not 0 but breaks the rule still meets
        // every rule below.
        if self.slots_per_epoch == 0 {
            return vec!["slotsPerEpoch at least 1".into()];
        }
        if self.slot_ms == 0 {
            return vec!["slotMs is a whole number of seconds, at least 1 s".into()];
        }
        let mut bad: Vec<String> = Vec::new();
        let mut fault = |cond: bool, why: &str| {
            if cond {
                bad.push(why.to_string());
            }
        };
        // 3.2, first as `check_rule_set` holds them:
        // FAULTS at 4 items and 4,096 bytes, which 8.5's staged sizes, the
        // records a block writes, their bytes and their deletion rate are
        // from; only a vector's schedule, built test-only, holds fewer
        // bytes. Then 8.5's seats against its encodings: the largest
        // description within 16 parts and the largest bundle within 64
        // chunks (14,920 keys at the launch clock, vector `seatsEdge`).
        let fc = self.section_cap(SECTION_FAULTS);
        fault(
            fc.max_items != 4 || !(if test_only { fc.max_bytes <= 4_096 } else { fc.max_bytes == 4_096 }),
            "sectionCap.5 at 4 items and 4,096 bytes (8.5)",
        );
        let part = (i128::from(fc.max_bytes) - 6).min(i128::from(crate::consensus::PART_DATA_MAX));
        // The bundle half follows from the description half wherever
        // FAULTS is at 4,096 bytes (`the_seats_rules_bundle_half_follows`:
        // at most 391,108 bytes, 24 chunks); it stays, as the reference
        // keeps it.
        fault(
            self.largest_description_bytes() > i128::from(crate::consensus::MAX_PARTS) * part
                || self.largest_bundle_bytes()
                    > i128::from(crate::consensus::MAX_CHUNKS * crate::consensus::CHUNK_BYTES),
            "8.5's largest description within 16 parts and its largest bundle within 64 chunks",
        );
        fault(self.slot_ms < 1_000 || self.slot_ms % 1_000 != 0, "slotMs is a whole number of seconds, at least 1 s");
        fault(self.epoch_ms() == 0 || DAY_MS % self.epoch_ms() != 0, "an epoch divides a UTC day");
        fault(
            !(0 < self.block_send_ms
                && self.block_send_ms < self.vote_deadline_ms
                && self.vote_deadline_ms < self.slot_ms),
            "0 < blockSend < voteDeadline < slot",
        );
        let (num, den) = (u32::from(self.finality_num), u32::from(self.finality_den));
        fault(num * 3 < den * 2 || num >= den, "2/3 <= finality threshold < 1");
        fault(!(0 < self.floor_num && self.floor_num <= self.floor_den), "0 < floor <= 1");
        for (name, bps) in [
            ("capBps", self.cap_bps),
            ("proposerShareBps", self.proposer_share_bps),
            ("systemWorkBps", self.system_work_bps),
            ("proposerBoostWindowBps", self.proposer_boost_window_bps),
        ] {
            fault(bps > 10_000, &format!("{name} at most 10,000"));
        }
        fault(self.proposer_boost_pct > 100, "proposerBoostPct at most 100");
        let block = u64::from(self.block_max_bytes);
        fault(self.block_max_home_bytes > self.block_max_bytes, "blockMaxHomeBytes <= blockMaxBytes");
        fault(self.max_tx_bytes as u64 > block, "maxTxBytes <= blockMaxBytes");
        fault(
            u64::from(self.section_cap(SECTION_TXS).max_bytes) + BLOCK_FIXED_BYTES > block,
            "TXS maxBytes + 624 <= blockMaxBytes",
        );
        fault(
            u64::from(self.consensus_reserve_bytes) + BLOCK_FIXED_BYTES > block,
            "consensusReserveBytes + 624 <= blockMaxBytes",
        );
        for (name, zero) in [
            ("voteInclusionEpochs", self.vote_inclusion_epochs == 0),
            ("systemChunkItems", self.system_chunk_items == 0),
            ("maxValidityMs", self.max_validity_ms == 0),
            ("randaoKeepMs", self.randao_keep_ms == 0),
        ] {
            fault(zero, &format!("{name} positive"));
        }
        fault(
            self.section_cap(1).max_items != 1 || self.section_cap(SECTION_TXS).max_items == 0,
            "CONTEXT holds exactly one item and TXS is open",
        );
        let res = &self.fee_resources;
        fault(res.len() > MAX_FEE_RESOURCES, "at most 8 fee resources, the most header field 13 lists");
        let kinds: Vec<(u8, u16)> = res.iter().map(|(_, r)| (r.kind, r.section_id)).collect();
        let distinct = kinds.iter().collect::<std::collections::BTreeSet<_>>().len() == kinds.len();
        fault(
            !distinct || !kinds.contains(&(KIND_BYTES, SECTION_TXS)) || !kinds.contains(&(KIND_RU, SECTION_TXS)),
            "one bytes and one RU resource for TXS; no duplicates",
        );
        for (id, r) in res {
            fault(!matches!(r.kind, KIND_BYTES | KIND_RU), &format!("fee resource {id}: kind 1 or 2"));
            fault(
                !(1..=FIRST_SECTIONS as u16).contains(&r.section_id),
                &format!("fee resource {id}: a body section the rule version defines"),
            );
            fault(
                !(0 < r.target_per_slot && r.target_per_slot <= r.max_per_block)
                    || r.min_base_fee == 0
                    || r.change_denominator == 0,
                &format!("fee resource {id} bounds"),
            );
            fault(
                u128::from(r.max_per_block) > 2 * u128::from(r.target_per_slot),
                &format!("fee resource {id}: maximum at most twice the target"),
            );
            fault(
                r.kind == KIND_BYTES && r.max_per_block > block,
                &format!("fee resource {id}: bytes above blockMaxBytes"),
            );
            fault(
                r.kind == KIND_RU && r.section_id == SECTION_TXS && self.max_tx_work > r.max_per_block,
                "maxTxWork <= the TXS RU maximum",
            );
        }
        fault(
            self.max_tx_work < MIN_MAX_TX_WORK,
            "maxTxWork at least 5,800,000, so the worst legitimate transactions fit",
        );
        for (kind, field) in [(KIND_BYTES, "maxBytes"), (KIND_RU, "maxRu")] {
            for (_, r) in res.iter().filter(|(_, r)| r.kind == kind) {
                let cap = self.section_cap(r.section_id);
                let section_max = if kind == KIND_BYTES { u64::from(cap.max_bytes) } else { cap.max_ru };
                fault(r.max_per_block != section_max, &format!("a section's {field} equals its resource's maximum"));
            }
        }
        fault(
            !(1..=MAX_ROUTE_RECIPIENTS).contains(&self.max_payout_recipients),
            "maxPayoutRecipients from 1 to 58, so a route's current and next fit one value",
        );
        fault(
            (self.max_payout_credits as usize) < self.max_payout_recipients,
            "maxPayoutCredits at least maxPayoutRecipients",
        );
        fault(
            self.tx_topic_max_items == 0 || (self.tx_topic_max_bytes as usize) < self.max_tx_bytes,
            "txTopicMaxItems positive and txTopicMaxBytes at least maxTxBytes, so one transaction fits a message (3.5)",
        );
        bad.extend(self.later_key_faults());
        // The decision export (P61 1.28, rule version 18): its operation
        // only with rule version 7's decisions.
        bad.extend(crate::decisions_export::faults(self));
        // Rule version 17's submission edits: their operation only with rule
        // version 7's decisions.
        bad.extend(crate::submission_edit::faults(self));
        // Curation: its four operations together, and only with rule
        // version 7's waves and decisions.
        bad.extend(crate::curation::faults(self));
        let mut fault = |cond: bool, why: &str| {
            if cond {
                bad.push(why.to_string());
            }
        };
        fault(self.system_work_bps == 0, "systemWorkBps positive");
        // 3.2: the system budget holds the worst day's
        // must-end system work within 70%, and a block's system commit is at
        // most 2% of the vote deadline. As the reference's `check_rule_set`,
        // every rule set is held to both, rule set L's at rule version 1's
        // prices as the worst day counts them; a vector's own clock and rule
        // set L's schedules are checked without them (`faults_test_only`,
        // `Schedule::new_l`). A slot that breaks slotMs's own rule is checked
        // too; the budget's slot count takes it at 1 ms at least.
        let system = !test_only && self.system_work_bps > 0;
        fault(
            system && self.worst_system_day().0 * 10 > self.system_day_budget() * 7,
            "systemWorkBps holds the worst day's system work within 70% of the day's system budget (3.2)",
        );
        fault(
            system && !self.commit_rule_holds(),
            "a block's system commit at most 2% of the vote deadline (3.2, 8.3)",
        );
        // Rule version 12's fence cursor: its writes a block within the
        // commit rule's headroom (the rule above, which counts its part),
        // and enough of them to end before the first fix (the reference's
        // `check_rule_set`).
        let floor = u64::from(crate::validator_seat::FENCE_WRITES_FLOOR);
        let pinned = u64::from(crate::validator_seat::FENCE_CHUNK_WRITES);
        fault(
            system && self.validator_seat() && pinned.min(self.fence_commit_writes()) < floor,
            "rule version 12's fence cursor holds at least 118 writes a block within the commit rule (3.2)",
        );
        fault(
            !(1..=MAX_AUTH_KEYS).contains(&self.max_validator_keys_per_account),
            "maxValidatorKeysPerAccount from 1 to 64, an authorization's CE key list (8.1)",
        );
        fault(self.committee_cap == 0 || self.max_committees_per_slot == 0, "committee cap and count positive");
        // Section 8's bounds: a VOTES item's committee bits and
        // counts, the roster within an epoch's seats and the Participation
        // bits, a slot's whole vote in one VOTES item, a full authorization
        // in one AUTH item, the roster's fix time, the fault window's seed
        // mixes, the ladder and C11's step.
        fault(
            self.max_committees_per_slot > MAX_COMMITTEES_PER_SLOT,
            "maxCommitteesPerSlot at most 16, the bits of a vote item's committee field (8.3)",
        );
        fault(
            u32::from(self.committee_cap) * u32::from(self.max_committees_per_slot) > MAX_VOTE_COUNTS,
            "committeeCap x maxCommitteesPerSlot at most 4,096, a vote item's counts (8.3)",
        );
        let seats =
            u64::from(self.committee_cap) * u64::from(self.max_committees_per_slot) * u64::from(self.slots_per_epoch);
        fault(
            !(1..=seats.min(u64::from(MAX_ROSTER_KEYS))).contains(&u64::from(self.max_roster_keys)),
            "maxRosterKeys from 1 to the committee seats of an epoch and to 32,000 (8.2)",
        );
        let per_slot = u64::from(self.max_roster_keys).div_ceil(u64::from(self.slots_per_epoch));
        fault(
            VOTE_ITEM_FIXED + 2 * per_slot > u64::from(self.section_cap(SECTION_VOTES).max_bytes),
            "a slot's whole vote fits one VOTES item (8.3)",
        );
        fault(
            AUTH_ITEM_FIXED + AUTH_ITEM_PER_KEY * u64::from(self.max_validator_keys_per_account)
                > u64::from(self.section_cap(SECTION_AUTH).max_bytes),
            "an authorization of maxValidatorKeysPerAccount keys fits AUTH's maxBytes (8.1)",
        );
        let epoch = self.epoch_ms();
        fault(
            !(u64::from(self.tdh_apply_from_ms) < u64::from(self.roster_fix_ms)
                && DAY_MS.checked_sub(epoch).is_some_and(|last| u64::from(self.roster_fix_ms) <= last)),
            "rosterFixMs after tdhApplyFromMs, and an epoch before the day ends (8.1)",
        );
        fault(
            !(u64::from(self.roster_fix_ms) + epoch <= self.active_window_ms
                && self.active_window_ms < self.lease_ms
                && self.lease_ms <= MAX_DELAY_MS),
            "rosterFixMs + an epoch <= activeWindowMs < leaseMs <= 365 days, so the anchor's accounts are active at day N0 + 1's fix and the sums fit (8.1)",
        );
        fault(
            (u128::from(self.fault_window_days) + 1) * u128::from(DAY_MS) + 2 * u128::from(epoch)
                > u128::from(self.randao_keep_ms),
            "the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)",
        );
        let lad = &self.incident_ladder;
        fault(
            !(0 < lad.first && lad.first <= lad.second && lad.second <= lad.third) || lad.lookback_days == 0,
            "incidentLadder: 0 < first <= second <= third, and a look-back (8.5)",
        );
        fault(self.fault_exclusion_from > 2, "faultExclusionFrom 0, 1 or 2 (8.5)");
        fault(self.safety_exclusion > 1, "safetyExclusion 0 or 1 (8.5)");
        fault(self.fork_choice_version != 1 || self.issuance_rule != 1, "forkChoiceVersion and issuanceRule defined");
        fault(self.section_cap(1).max_bytes < 128, "CONTEXT maxBytes at least 128");
        fault(
            (1..=SECTIONS as u16).any(|i| i != SECTION_TXS && self.section_cap(i).max_ru != 0),
            "maxRu zero outside TXS",
        );
        fault(self.randao_keep_ms < self.epoch_ms(), "randaoKeepMs at least an epoch");
        // The AI row (1.17, as 6529 AI's page revises it, its
        // item 12): while SERVING_GRANT runs, no entry deletes a RANDAO mix
        // sooner than 7 days after its epoch began, so a signed key list
        // naming that epoch can land for as long as its anchor allows.
        fault(
            self.runs(crate::ops::code::SERVING_GRANT, 1) && self.randao_keep_ms < crate::ai_ops::MAX_GRANT_POST_MS,
            "randaoKeepMs at least maxGrantPostMs while module 0x10 runs (1.17)",
        );
        fault(
            u128::from(self.vote_inclusion_epochs) * u128::from(self.epoch_ms()) > u128::from(DAY_MS),
            "voteInclusionEpochs epochs at most a day, so a day's votes end within the next day (7.3)",
        );
        // Rule version 3's keys (3.2, the draft rules
        // lines 39271-39290), each where the rule set's rule version
        // registers it (the reference checks a key the rule set holds; a
        // vector's logs may register vestRule alone). 8.2's
        // proposer window: at most 64 epochs, and with the inclusion epochs
        // before it and the epoch it ends before, within a day, so it reads
        // at most the day before's roster, which 8.1 keeps. 7.4: vestRule 1
        // or 2; under 2, vestDivisor from 1 to 90, the most entries
        // VestEntries holds, and the best-effort walk on a day whose blocks
        // all leave it its share taking more accounts than the roster holds
        // keys, a capacity rule that a vector's own clock skips, as the
        // budget rule.
        let [p_key, vest_key] = crate::params::KEYS_V3;
        if self.registered().contains(&p_key) {
            let window = u128::from(self.vote_inclusion_epochs) + u128::from(self.proposer_window_epochs) + 1;
            if self.proposer_window_epochs > 64 {
                fault(true, "proposerWindowEpochs at most 64 (8.2)");
            } else {
                fault(
                    window * u128::from(self.epoch_ms()) > u128::from(DAY_MS),
                    "the proposer window within a day: (voteInclusionEpochs + proposerWindowEpochs + 1) epochs at most a day (8.2)",
                );
            }
        }
        // Rule version 4's key (3.2, 8.2), where the rule set's rule
        // version registers it, as the reference's check_rule_set has it
        // between the proposer window and vestRule: backupDelayMs 0, no
        // backup, or above blockSendMs and below the boost window's end, so
        // a backup's block can be boosted and the boost's floor for it,
        // backupDelayMs - blockSendMs, is above 0 (8.8).
        if self.registered().contains(&crate::params::BACKUP_DELAY_MS) {
            let delay = u64::from(self.backup_delay_ms);
            fault(
                delay != 0 && !(u64::from(self.block_send_ms) < delay && delay < self.boost_window_ms()),
                "backupDelayMs 0, or above blockSendMs and below the boost window's end (8.2)",
            );
            // An epoch's first slot has no backup, and from rule version 4
            // the roster slot is an epoch's second (8.2).
            fault(
                self.slots_per_epoch < 2,
                "slotsPerEpoch at least 2 from rule version 4, so an epoch has a slot after its first (8.2)",
            );
        }
        if self.registered().contains(&crate::params::AUDIT_REF_MAX) {
            fault(self.audit_ref_max > 1, "auditRefMax 0 or 1");
        }
        if self.registered().contains(&vest_key) {
            fault(!(1..=2).contains(&self.vest_rule), "vestRule 1 or 2 (7.4)");
            fault(
                self.is_linear() && !(1..=90).contains(&self.vest_divisor),
                "vestDivisor from 1 to 90 under vestRule 2 (7.4)",
            );
            fault(
                self.is_linear()
                    && !test_only
                    && self.off_roster_rate().is_none_or(|rate| rate <= u128::from(self.max_roster_keys)),
                "the best-effort walk takes more than maxRosterKeys accounts a day under vestRule 2 (7.4)",
            );
        }
        // Rule version 3's two guards went with their code: the proposer's
        // with D180's (M3), vestRule 2's with D181's (M4b). vestRule's other
        // values break 3.2's rule above.
        for (id, r) in res {
            fault(r.min_base_fee > SUPPLY_CAP, &format!("fee resource {id}: floor at most 21e27"));
        }
        fault(self.vest_divisor == 0, "vestDivisor positive");
        // 7.4's reverse-crossing bound needs vestDust at least 1.
        fault(self.vest_dust < 1, "vestDust positive");
        fault(self.fees_vest, "feesVest false: rule version 1 defines no vested fees");
        fault(
            self.max_settle_credits < u32::from(self.max_payout_credits),
            "maxSettleCredits at least maxPayoutCredits",
        );
        fault(self.payout_credit_fee > SUPPLY_CAP, "payoutCreditFee at most 21e27");
        fault(!(1..=31).contains(&self.off_roster_settle_days), "offRosterSettleDays from 1 to 31 (7.5)");
        fault(!(1..=10_000).contains(&self.off_roster_work_bps), "offRosterWorkBps from 1 to 10,000 (7.5)");
        // [6] (7.5 at the reference): where the rule set
        // holds awardWalkDaysMax, after the off-roster rules, as the
        // reference's check_rule_set orders it (the reference).
        fault(
            self.holds_key(crate::params::AWARD_WALK_DAYS_MAX) && !(1..=31).contains(&self.award_walk_days_max),
            "awardWalkDaysMax from 1 to 31 (7.5)",
        );
        fault(!currencies().contains(&self.currency_asset), "currencyAsset $fake6529's or $6529's assetId (3.2)");
        fault(u64::from(self.tdh_apply_from_ms) >= DAY_MS, "tdhApplyFromMs within the day");
        // Rule version 5's keys (3.2, 8.10), where the rule set's rule
        // version registers them: the mode 0 or 1, and 1 under $6529, the
        // only mode Lean proves; the window at most 8 days; the items
        // leaving SYSTEM room for the apply; an item's new keys within 5.4's
        // bound; and the bar's floor from 3/4 to 1, so the bar,
        // `w x 3 > 2 x max(X, (W - F) x floor)`, never falls to half of W -
        // F or below: a minority never sets TDH.
        if self.registers_v5() {
            fault(self.tdh_agree_mode > 1, "tdhAgreeMode 0 or 1 (8.10)");
            fault(
                self.currency_asset == ids::asset_6529() && self.tdh_agree_mode != 1,
                "tdhAgreeMode 1 under $6529 (3.6, 8.10)",
            );
            fault(
                !(1..=TDH_PENDING_DAYS_MAX).contains(&self.tdh_pending_days),
                "tdhPendingDays from 1 to 7, so the window holds at most 8 days (8.10)",
            );
            fault(
                self.tdh_attest_items_max == 0
                    || self.tdh_attest_items_max >= self.section_cap(SECTION_SYSTEM).max_items,
                "tdhAttestItemsMax from 1 to SYSTEM's maxItems less one, so the apply fits beside them (8.10)",
            );
            fault(
                !(1..=TDH_ATTEST_KEYS_CAP).contains(&self.tdh_attest_keys_max),
                "tdhAttestKeysMax from 1 to 4,096 (8.10, 5.4)",
            );
            let (num, den) = (u32::from(self.tdh_floor_num), u32::from(self.tdh_floor_den));
            fault(
                den == 0 || 4 * num < 3 * den || num > den,
                "3/4 <= tdhFloorNum / tdhFloorDen <= 1, so the bar is above half of W - F (8.10)",
            );
        }
        fault(!(1..=self.version).contains(&self.min_tx_rule_version), "1 <= minTxRuleVersion <= ruleVersion");
        // Rule version 9's key, where the rule set holds it (P61 "Passkeys
        // and native wallets"): check_rule_set's last rule in
        // draft P, after assetCreateFee's (rule version 12, no key here);
        // minTxRuleVersion's above is the entries' check there.
        if let Some(why) = self.everyday_reserve_rule(self.holds_key(crate::params::KEYS_WALLET_RULES[0])) {
            bad.push(why.to_string());
        }
        // Rule version 17's key and floor ([17]), where the rule set
        // registers walletCosignFromRuleVersion or its definition opens the
        // section (`cosign::key_faults`).
        bad.extend(crate::cosign::key_faults(self, &|k| self.holds_key(k)).into_iter().map(String::from));
        // Contract wallets' approvals (rule version 18): the keys exactly
        // where the definition opens them, and the lifetime's range
        // (`approvals::key_faults`).
        bad.extend(crate::approvals::key_faults(self, &|k| self.holds_key(k)).into_iter().map(String::from));
        // [19] where the rule set holds them, after the rules above and in
        // this order (3.2; P61 "Pools", vector poolsFeeRange): the pools'
        // create fee never above the currency's cap, as assetCreateFee, and
        // their lock at least 1, since at 0 a full withdrawal could empty a
        // pool. The network account's [19] rules come after them.
        let mut fault = |cond: bool, why: &str| {
            if cond {
                bad.push(why.to_string());
            }
        };
        fault(
            self.holds_key(crate::params::POOL_CREATE_FEE) && self.pool_create_fee > SUPPLY_CAP,
            "poolCreateFee at most 21e27",
        );
        fault(
            self.holds_key(crate::params::MIN_LIQUIDITY) && !(1..=1_000_000).contains(&self.min_liquidity),
            "minLiquidity from 1 to 1,000,000",
        );
        bad.extend(crate::network::key_faults(self, &|k| self.holds_key(k)).into_iter().map(String::from));
        bad
    }

    /// everydayReserve's rule (the spec's check_rule_set, the network
    /// draft P): where the rule set holds 0x0690 (`holds`), from 1 to
    /// 100e18 (`wallet_rules::everyday_reserve_valid`), else its reason.
    /// No row of this table registers the key yet; the row that opens the
    /// wallet rules does, and every_rule_of_3_2_has_its_fault takes this
    /// rule's case from then.
    pub fn everyday_reserve_rule(&self, holds: bool) -> Option<&'static str> {
        (holds && !crate::wallet_rules::everyday_reserve_valid(self.everyday_reserve))
            .then_some("everydayReserve from 1 to 100e18")
    }

    /// 3.2's rules over the [L] keys, the reference's `_check_later_keys`'s
    /// checks in its order and words, gated key by key: each where the rule
    /// set holds the keys it reads (`keys_in_force`; 3.2: an [L] key is
    /// registered by the rule version that opens its feature). A rule over
    /// two or three keys checks each part whose key is held. The reference
    /// gates them all at once on holding the [L] keys
    /// (`schedule.is_rule_set_l`); the two agree for every registry today,
    /// since rule set L holds every [L] key at any rule version and rule
    /// versions 1 to 4 and the switch hold none. P61 and the reference say
    /// it key by key before a row registers some [L] keys and not others.
    fn later_key_faults(&self) -> Vec<String> {
        let reg = self.keys_in_force();
        let has = |key: u16| reg.binary_search(&key).is_ok();
        let mut bad: Vec<String> = Vec::new();
        // The fee sponsors' (P61 "Fee sponsors: rule version 11"), each
        // where the rule set registers its key, which comes with the row
        // that calls `sponsor::open`.
        bad.extend(crate::sponsor::key_faults(self, &has).into_iter().map(String::from));
        let mut fault = |cond: bool, why: &str| {
            if cond {
                bad.push(why.to_string());
            }
        };
        for (key, name, zero) in [
            (0x060D, "maxPendingPerSender", self.max_pending_per_sender == 0),
            (0x060E, "maxPendingPerRecipient", self.max_pending_per_recipient == 0),
            (0x0612, "minPendingAmount", self.min_pending_amount == 0),
            (0x0650, "policyFeePerDay", self.policy_fee_per_day == 0),
        ] {
            fault(has(key) && zero, &format!("{name} positive"));
        }
        for (key, name, ms) in [
            (0x060C, "pendingExpiryMs", self.pending_expiry_ms),
            (0x0611, "recoveryDelayMs", self.recovery_delay_ms),
            (0x0615, "policyDelayMs", self.policy_delay_ms),
        ] {
            fault(has(key) && !(DAY_MS..=MAX_DELAY_MS).contains(&ms), &format!("{name} from a day to 365 days"));
        }
        fault(
            has(0x0614) && !(1..=16).contains(&self.max_shared_members),
            "maxSharedMembers from 1 to 16, the signature list's room",
        );
        fault(
            (has(0x0616) && self.max_proposal_ms < DAY_MS) || (has(0x0617) && self.max_open_proposals == 0),
            "maxProposalMs at least a day, maxOpenProposals positive",
        );
        // [12] The payment wait cap (1.12): where the rule set registers
        // maxProposalMs under the cap, a proposal open that long holds a
        // week of approvals and the longest wait.
        fault(
            self.delay_cap() && has(0x0616) && crate::delay_cap::window_too_short(self.max_proposal_ms),
            "maxProposalMs at least maxProposalDelayHours and a week (the payment wait cap)",
        );
        fault(
            has(0x0613) && !(4..=16).contains(&self.max_wallets_per_identity),
            "maxWalletsPerIdentity from 4 (Ethereum's limit) to 16",
        );
        fault(
            (has(0x0618) && self.senior_days == 0)
                || (has(0x0619) && self.keep_wait_ms < DAY_MS)
                || (has(0x061A) && !(1..=8).contains(&self.max_merged_aliases)),
            "seniorDays positive, keepWaitMs at least a day, maxMergedAliases from 1 to 8",
        );
        fault(
            has(0x0640) && !(1..=crate::schema::MAX_REP_READS).contains(&self.max_rep_reads),
            "maxRepReads from 1 to 256",
        );
        // [6] (1.14 at the reference; the reference's
        // `_check_v6_keys`), each where the rule set holds its key: the [L]
        // keys rule version 6 is the first to run, then its own.
        // importFileHash's rule relates entries (`Schedule::check`).
        fault(has(0x0609) && !(1..=1u64 << 59).contains(&self.max_vote_abs), "maxVoteAbs from 1 to 2^59 (1.14)");
        fault(has(0x0606) && self.max_session_keys == 0, "maxSessionKeys positive (1.14)");
        fault(has(0x0607) && self.max_grants == 0, "maxGrants positive (1.14)");
        fault(has(0x0608) && self.max_ratings_per_rater == 0, "maxRatingsPerRater positive (1.14)");
        fault(
            has(0x0605) && !(DAY_MS..=MAX_DELAY_MS).contains(&self.max_session_lifetime_ms),
            "maxSessionLifetimeMs from a day to 365 days (1.14)",
        );
        fault(
            has(0x060A) && !(DAY_MS..=MAX_DELAY_MS).contains(&self.handle_cooldown_ms),
            "handleCooldownMs from a day to 365 days (1.14)",
        );
        fault(
            has(crate::params::REJOIN_WAIT_MS) && !(DAY_MS..=MAX_DELAY_MS).contains(&self.rejoin_wait_ms),
            "rejoinWaitMs from a day to 365 days (1.14)",
        );
        fault(
            has(crate::params::IMPORT_RECORDS_PER_BLOCK) && !(128..=16_384).contains(&self.import_records_per_block),
            "importRecordsPerBlock from 128 to 16,384 (1.14)",
        );
        // [control] (the identity control rule): memberChangeDelayMs from a
        // day to 365 days, as the other delays; seniorDays' rule is 5.7's
        // above.
        // Where the rule set holds the key, or runs the control rule, whose
        // definition reads it.
        fault(
            (has(crate::params::MEMBER_CHANGE_DELAY_MS) || self.control_rule())
                && !(DAY_MS..=MAX_DELAY_MS).contains(&self.member_change_delay_ms),
            "memberChangeDelayMs from a day to 365 days (the control rule)",
        );
        // And maxTxWork at least the worst control change's bound at this
        // rule set's stateRuPerByte, so a first policy of 16 members signed
        // by 16 wallets is admitted (`work::control_worst_bound`). From rule
        // version 19 the floor counts the co-signers' Receivables and a
        // delegate's entry for each signer, in its own words
        // (`work::control_worst_delegates`).
        let short = self.control_rule() && self.max_tx_work < self.control_min_max_tx_work();
        fault(
            short && !self.wallet_delegates(),
            "maxTxWork at least the worst control change's bound, a first policy of 16 members signed by 16 wallets, at stateRuPerByte (the control rule)",
        );
        fault(
            short && self.wallet_delegates(),
            "maxTxWork at least 5,808,812 + 5,706 x stateRuPerByte, the worst control change (rule version 19)",
        );
        // [7] (1.15, 1.16), the reference's `row7_key_faults` in its order.
        // wavesImportFileHash's rule relates entries (`Schedule::check`).
        fault(
            has(0x0661) && !(1..=1_024).contains(&self.max_decisions_per_wave),
            "maxDecisionsPerWave from 1 to 1,024 (1.16)",
        );
        fault(has(0x0662) && self.max_entries_per_author == 0, "maxEntriesPerAuthor positive (1.16)");
        fault(
            (has(0x0663) || has(0x0664))
                && !(HOUR_MS <= self.min_gap_ms && self.min_gap_ms <= self.max_gap_ms && self.max_gap_ms <= MAX_GAP_MS),
            "minGapMs at least an hour and at most maxGapMs, which is at most 2^53 - 1 (1.16)",
        );
        fault(
            has(0x0665) && !time_lock_fits(self.max_time_lock_ms, self.slot_ms),
            "maxTimeLockMs at most 30 days; floor(30 days / slotMs) + 3 below 2^17, so slotMs at least 19,776 (1.16)",
        );
        fault(has(0x0666) && !(1..=64).contains(&self.max_live_pauses), "maxLivePauses from 1 to 64 (1.16)");
        fault(
            has(0x0667) && !(1..=1_024).contains(&self.max_active_entries),
            "maxActiveEntries from 1 to 1,024 (1.16)",
        );
        fault(has(0x0668) && !(1..=256).contains(&self.max_votes_per_voter), "maxVotesPerVoter from 1 to 256 (1.16)");
        // importRecordsPerBlock, the reference's next [7] rule, is [6]'s
        // above. Last, wherever the rule set holds a [7] key: maxTxWork at
        // least 5,870,000, so the worst VOTE_SET and SETTLEMENT_REQUEST fit
        // (5.4).
        // From rule version 11, wherever the rule set holds a key of row 11
        // (`params::KEYS_ROW11`), [11]'s higher floor replaces it in its
        // place, so a passkey wallet with its own policy fits 5.4's worst
        // transactions: one maxTxWork fault, as the reference's
        // (`row7_key_faults`, 3.2 [11]).
        let row11 = crate::params::KEYS_ROW11.iter().any(|k| has(*k));
        fault(
            !row11 && crate::params::KEYS_V7.iter().any(|k| has(*k)) && self.max_tx_work < self.row7_min_max_tx_work(),
            "maxTxWork at least 5,870,000 and 5,790,164 + 1,509 x stateRuPerByte with the [7] keys, so 5.4's worst transactions fit",
        );
        // [11]'s floor, a named rule no row of this table reaches yet (see
        // `row11_max_tx_work_rule`), pushed here, then the same closure for
        // the rules after it.
        if let Some(why) = self.row11_max_tx_work_rule(row11) {
            bad.push(why.to_string());
        }
        // Then [11]'s cap on stateRuPerByte, the reference's
        // "stateRuPerByte", before "spent" (`row11_state_ru_rule`).
        if let Some(why) = self.row11_state_ru_rule(row11) {
            bad.push(why.to_string());
        }
        let mut fault = |cond: bool, why: &str| {
            if cond {
                bad.push(why.to_string());
            }
        };
        // The reference's "spent", after maxTxWork: a voter holds at most
        // 1,024 votes in a decision (an import's ACTIVE entries, or
        // maxVotesPerVoter natively), so maxVoteAbs below 2^54 keeps its
        // spent inside uint64 whatever later entries change (1.16).
        fault(
            has(0x0660) && self.max_vote_abs >= 1 << 54,
            "maxVoteAbs below 2^54 with the [7] keys, so a voter's spent in a decision fits uint64 (1.16)",
        );
        // Then "wavesImportFileHash": the waves file names the identities
        // file (4.7 rule 2), so a non-zero hash needs a non-zero
        // importFileHash in the same rule set.
        fault(
            has(0x0660) && self.waves_import_file_hash != [0; 32] && self.import_file_hash == [0; 32],
            "wavesImportFileHash non-zero only beside a non-zero importFileHash, which the waves file names (4.7 rule 2)",
        );
        // [pTDH] (P65 section 11), in the table's order.
        fault(has(0x0680) && !(1..=128).contains(&self.max_grantees_per_tx), "maxGranteesPerTx from 1 to 128 (P65 11)");
        fault(
            has(0x0681) && !(1..=65_536).contains(&self.max_grants_per_grantor),
            "maxGrantsPerGrantor from 1 to 65,536 (P65 11)",
        );
        fault(has(0x0682) && !(1..=8).contains(&self.max_scope_items), "maxScopeItems from 1 to 8 (P65 11)");
        fault(has(0x0683) && !(1..=64).contains(&self.max_narrow_scopes), "maxNarrowScopes from 1 to 64 (P65 11)");
        fault(has(0x0684) && !(1..=16).contains(&self.max_revokes_per_tx), "maxRevokesPerTx from 1 to 16 (P65 11)");
        fault(has(0x0685) && self.min_grant_amount == 0, "minGrantAmount at least 1 (P65 11)");
        fault(has(0x0686) && self.grant_scan_wait_ms > DAY_MS, "grantScanWaitMs from 0 to 86,400,000 (P65 11)");
        // 6529 AI's paid channels (3.2 [15]), where the rule set holds
        // their keys: the reference's `channel_key_faults`, in its order and
        // words.
        if has(crate::params::CH_GRACE) {
            fault(self.ch_min_deposit > self.ch_max_deposit, "CH_MIN_DEPOSIT at most CH_MAX_DEPOSIT");
            fault(!(1..=SUPPLY_CAP).contains(&self.ch_max_deposit), "CH_MAX_DEPOSIT from 1 base unit to 21e27");
            fault(self.ch_min_lifetime > self.ch_max_lifetime, "CH_MIN_LIFETIME at most CH_MAX_LIFETIME");
            fault(self.ch_grace == 0, "CH_GRACE above 0");
            fault(
                self.ch_max_lifetime.checked_add(self.ch_grace).is_none_or(|t| t > 365 * DAY_MS),
                "CH_MAX_LIFETIME + CH_GRACE at most 365 days",
            );
        }
        // The created assets' key (catalogue F.7): never above the
        // currency's cap, as payoutCreditFee. A rule set with created
        // assets (`Rules::assets`) is one whose row registers it.
        fault(self.assets() && self.asset_create_fee > SUPPLY_CAP, "assetCreateFee at most 21e27");
        // The 6529 NFT's keys (catalogue F.7, NF1.9), in a rule set that
        // runs the NFT (`Rules::nft`), the one whose row registers them:
        // each within its range, and WORK_CREATE's largest body with its
        // envelope inside maxTxBytes, 555 + 32 a creator + 70 a share of
        // the two splits.
        let nft = self.nft();
        fault(nft && !(1..=16).contains(&self.max_mint_recipients), "maxMintRecipients from 1 to 16 (catalogue F.7)");
        fault(nft && self.max_royalty_bps > 10_000, "maxRoyaltyBps from 0 to 10,000 (catalogue F.7)");
        fault(nft && self.collection_create_fee > SUPPLY_CAP, "collectionCreateFee from 0 to 21e27 (catalogue F.7)");
        fault(nft && !(1..=64).contains(&self.max_work_creators), "maxWorkCreators from 1 to 64 (catalogue NF1.9)");
        fault(nft && self.max_work_classes == 0, "maxWorkClasses from 1 to 255 (catalogue NF1.9)");
        fault(
            nft && !(1..=32).contains(&self.max_split_recipients),
            "maxSplitRecipients from 1 to 32 (catalogue NF1.9)",
        );
        fault(nft && !(1..=16).contains(&self.max_mint_units), "maxMintUnits from 1 to 16 (catalogue NF1.9)");
        fault(
            nft && !(DAY_MS..=365 * DAY_MS).contains(&self.draft_life_ms),
            "draftLifeMs from 1 to 365 days (catalogue NF1.9)",
        );
        fault(nft && self.work_create_fee > SUPPLY_CAP, "workCreateFee from 0 to 21e27 (catalogue NF1.9)");
        fault(
            nft && !(3_600_000..=3_650 * DAY_MS).contains(&self.max_window_ms),
            "maxWindowMs from 1 hour to 3,650 days (catalogue NF1.9)",
        );
        // The market's keys (catalogue F.7), in a rule set that runs it
        // (`Rules::market`): within their ranges.
        let market = self.market();
        fault(market && self.max_open_orders_per_maker == 0, "maxOpenOrdersPerMaker from 1 to 65,535 (catalogue F.7)");
        fault(
            market && !(1..=365 * DAY_MS).contains(&self.max_order_ms),
            "maxOrderMs from 1 to 31,536,000,000 (catalogue F.7)",
        );
        let work_create_bytes =
            555 + 32 * u64::from(self.max_work_creators) + 70 * u64::from(self.max_split_recipients);
        fault(
            nft && work_create_bytes > self.max_tx_bytes as u64,
            "555 + 32 x maxWorkCreators + 70 x maxSplitRecipients at most maxTxBytes (catalogue NF1.9)",
        );
        // The held sends' keys, in a rule set that holds NFT sends
        // (`Rules::nft_held`), the one whose row registers them.
        let held = self.nft_held();
        fault(
            held && !(1..=65_535).contains(&self.max_receipts_per_recipient),
            "maxReceiptsPerRecipient from 1 to 65,535 (catalogue NF1.9)",
        );
        fault(
            held && !(1..=65_535).contains(&self.max_receipts_per_sender),
            "maxReceiptsPerSender from 1 to 65,535 (catalogue NF1.9)",
        );
        fault(
            held && !(3_600_000..=365 * DAY_MS).contains(&self.receipt_expiry_ms),
            "receiptExpiryMs from 1 hour to 365 days (catalogue NF1.9)",
        );
        // The NFT never runs without its held sends: a send to an address
        // that never signed waits (P61 "6529 NFT basics").
        fault(nft && !held, "the 6529 NFT opens with its held sends (P61 6529 NFT basics)");
        // With both rows, VOTE_SET's worst gains pTDH's 54 reads: fewer
        // votes a voter, and a higher floor on maxTxWork, keep it in a
        // transaction (P65 11; the prices lane redoes both from the waves
        // row's final figures).
        let both = has(0x0680) && crate::params::KEYS_V7.iter().any(|k| has(*k));
        fault(
            both && !(1..=PTDH_MAX_VOTES_PER_VOTER).contains(&self.max_votes_per_voter),
            "maxVotesPerVoter from 1 to 248 with the pTDH row and the [7] keys (P65 11)",
        );
        fault(
            both && self.max_tx_work < PTDH_MIN_MAX_TX_WORK,
            "maxTxWork at least 5,870,000 with the pTDH row and the [7] keys, so the worst VOTE_SET fits (P65 11)",
        );
        // The proposals row (1.12): where the definition runs
        // PROPOSAL_CREATE under native membership, maxTxWork fits the
        // worst PROPOSAL_APPROVE, its cap's entries each counted
        // (`proposals::max_approvals`: 43 under the wallet rules, 44
        // without), at the rule set's own prices
        // (`proposals::worst_approve`). From rule version 18 each entry
        // also writes its approver's mark (the one way to sign), 90 bytes,
        // so the floor is 3,870 x stateRuPerByte more under the wallet
        // rules, with its own words; the row that opens rule version 18
        // raises maxTxWork to 6,150,000 for it
        // (`approvals::MAX_TX_WORK_ENTRY`), which holds the floor up to
        // stateRuPerByte 51. Each message stays on one line, as
        // every_rule_of_3_2_has_its_fault reads them from this source.
        let marks = self.eth_approvals();
        let short = self.proposals() && self.max_tx_work < self.proposals_min_max_tx_work();
        fault(
            short && !marks,
            "maxTxWork at least 4,968,728 + 19,156 x stateRuPerByte, so the worst PROPOSAL_APPROVE fits (3.2, 1.36)",
        );
        fault(
            short && marks,
            "maxTxWork at least 4,968,728 + 23,026 x stateRuPerByte, so the worst PROPOSAL_APPROVE fits with its approvers' marks (3.2, 1.36)",
        );
        // Rule version 8's handle limits (P61, "Handle claims limited by
        // TDH"): the claim wait and the season at most a year, so
        // handleSeasonDays, a uint16, can't hold a claim back for 179 years.
        // Each keys on its own key's registration where P61 says "with the
        // handle limits" (handleMinTdh, 0x065D): the same, as the three
        // keys register together (`params::KEYS_HANDLES`).
        fault(
            has(0x065E) && self.handle_claim_wait_ms > MAX_DELAY_MS,
            "handleClaimWaitMs at most 365 days (handle claims)",
        );
        fault(has(0x065F) && self.handle_season_days > 365, "handleSeasonDays at most 365 (handle claims)");
        // Escrow's (P61 "Escrow: rule version 11"), each where the rule set
        // registers its keys, which come with the row that calls
        // `escrow::open`.
        bad.extend(crate::escrow::key_faults(self, &has).into_iter().map(String::from));
        // Held transfers' key (P61 "Held transfers from addresses"), where
        // the rule set registers it, which comes with the row that calls
        // `held_transfers::open`.
        bad.extend(crate::held_transfers::key_faults(self, &has).into_iter().map(String::from));
        // The handle corrections' key (P61 3.2 [13]), where the rule set
        // registers it, which comes with the row that calls
        // `handle_fix::open`; its rule between entries is
        // `Schedule::check`'s.
        bad.extend(crate::handle_fix::key_faults(self, &has).into_iter().map(String::from));
        bad.extend(self.eth_key_faults(&has));
        bad.extend(self.bridge_family_key_faults(&has));
        if self.network_id == crate::ids::NETWORK_ID_CHAIN_1 && has(crate::params::KEYS_NFT_AGREEMENTS[0]) {
            bad.extend(self.nft_agreement_faults().into_iter().map(String::from));
        }
        // The decision export's and the delivery jobs' rules (4) to (10)
        // (P61 1.31), after the outbox's (1) to (3), which the line above
        // holds.
        bad.extend(self.delivery_key_faults(&has));
        if crate::r19_bridge::registered_mirrors(self) {
            bad.extend(self.nft_bridge_faults().into_iter().map(String::from));
        }
        // Proposal actions' gate key (rule version 15, proposed), where the
        // rule set registers it, which comes with the row that calls
        // `proposal_actions::open`.
        bad.extend(crate::proposal_actions::key_faults(self, &has).into_iter().map(String::from));
        // Delayed large payments' [16] rules, where the rule set registers
        // their keys, which come with rule version 17's row.
        bad.extend(self.holds_key_faults(&has));
        bad
    }

    /// 3.2's [16] rules (delayed large payments), each where the rule set
    /// holds its key (`has`): the window's factor at most 40, so its refill
    /// stays below 2^128; holds due an hour to 30 days after they are made,
    /// never sooner than a change of the limit (so `policyDelayMs` is at
    /// most 30 days wherever PAYMENT_HOLD is open); sendable a day to 30
    /// days; and maxTxWork's floor in place of [11]'s, with
    /// `stateRuPerByte` at most 51.
    pub fn holds_key_faults(&self, has: &dyn Fn(u16) -> bool) -> Vec<String> {
        let mut bad = Vec::new();
        let mut fault = |cond: bool, why: &str| {
            if cond {
                bad.push(why.to_string());
            }
        };
        fault(
            has(0x0691) && !(1..=crate::holds::HOLD_WINDOW_FACTOR_MOST).contains(&self.hold_window_factor),
            "holdWindowFactor from 1 to 40, so the window's refill stays below 2^128 (delayed large payments)",
        );
        fault(
            has(0x0692)
                && (!(HOUR_MS..=30 * DAY_MS).contains(&self.hold_delay_ms)
                    || self.hold_delay_ms < self.policy_delay_ms),
            "holdDelayMs from an hour to 30 days, and not below policyDelayMs (delayed large payments)",
        );
        fault(
            has(0x0693) && !(DAY_MS..=30 * DAY_MS).contains(&self.hold_life_ms),
            "holdLifeMs from a day to 30 days (delayed large payments)",
        );
        fault(
            has(0x0691) && (self.state_ru_per_byte > 51 || self.max_tx_work < self.holds_min_max_tx_work()),
            "maxTxWork at least the larger of 5,980,000 and 5,890,804 + 1,659 x stateRuPerByte, and stateRuPerByte at most 51 (delayed large payments)",
        );
        bad
    }

    /// 3.2's [16] floor on maxTxWork: the larger of 5,980,000 and
    /// 5,890,804 plus 1,659 x stateRuPerByte, [11]'s with entry 0's
    /// Receivable check and a tipped heavy transaction's MoneySpend read
    /// and write.
    pub fn holds_min_max_tx_work(&self) -> u64 {
        (5_890_804 + 1_659 * u64::from(self.state_ru_per_byte)).max(5_980_000)
    }

    /// 3.2's [11] floor on maxTxWork: where the rule set holds a key of row
    /// 11 (`holds`), at least `row11_min_max_tx_work`, else its reason. No
    /// row of this table registers such a key yet; the composed row 11
    /// will, and every_rule_of_3_2_has_its_fault takes
    /// this rule's case from then (a name the file's fault scan does not
    /// read as a `fault(` call, as `everyday_reserve_rule`).
    pub fn row11_max_tx_work_rule(&self, holds: bool) -> Option<&'static str> {
        (holds && self.max_tx_work < self.row11_min_max_tx_work()).then_some(
            "maxTxWork at least 5,960,000 and 5,883,404 + 1,509 x stateRuPerByte from rule version 11, so a passkey wallet with a policy fits 5.4's worst transactions",
        )
    }

    /// The least `maxTxWork` under rule version 11's keys at this rule set's
    /// `stateRuPerByte` (3.2 [11]): 5,960,000, or 5,883,404 + 1,509 x
    /// stateRuPerByte where that is more.
    pub fn row11_min_max_tx_work(&self) -> u64 {
        let at = ROW11_MIN_TX_WORK_BASE + ROW7_MIN_TX_WORK_PER_STATE_RU * u64::from(self.state_ru_per_byte);
        ROW11_MIN_MAX_TX_WORK.max(at)
    }

    /// 3.2's [11] cap on stateRuPerByte: where the rule set holds a key of
    /// row 11 (`holds`), at most `ROW11_MAX_STATE_RU_PER_BYTE`, else its
    /// reason. A named rule, as `row11_max_tx_work_rule`, until a row
    /// registers such a key.
    pub fn row11_state_ru_rule(&self, holds: bool) -> Option<&'static str> {
        (holds && self.state_ru_per_byte > ROW11_MAX_STATE_RU_PER_BYTE).then_some(
            "stateRuPerByte at most 51 from rule version 11, so the maxTxWork floor holds 5.4's worst transactions",
        )
    }

    /// The rules of the families that open at rule version 18 (P61 1.24
    /// "Listed contracts on the Ethereum input", 1.25 "Outbox" and 1.26
    /// "Bridge", each's "The rule set is valid only when"), in the sections'
    /// order and words, each where the rule set holds its keys (`has`), then
    /// the switches' needs: the listed contracts need the Ethereum input,
    /// the bridge the listed contracts, the outbox's keys and rule version
    /// 12's created assets (1.26: "A bridged asset is an asset as rule
    /// version 12 has them"). Rule (5) of the listed contracts, SYSTEM's
    /// items with room for ETH_EVENTS and the apply, takes the place of
    /// 1.19's rule (10) from the opening rule version; this rule set keeps
    /// both, rule (5) the stricter.
    fn bridge_family_key_faults(&self, has: &dyn Fn(u16) -> bool) -> Vec<String> {
        use crate::params as k;
        let contract_limit_ok = self.max_line_contracts == 1;
        #[cfg(feature = "test-clock")]
        let contract_limit_ok = contract_limit_ok || crate::actions::gateway::active(self);
        let mirrors = crate::r19_bridge::registered_mirrors(self);
        let lines = has(k::MAX_ETH_LINES);
        let max_items = u32::from(self.section_cap(SECTION_SYSTEM).max_items);
        // A value past the lines names none, so it is a fault; the key
        // is checked, not added, so a value near 2^16 can't overflow.
        let register_ok = self.outbox_value_register == 0
            || crate::params::ETH_LINE_BASE
                .checked_add(self.outbox_value_register)
                .and_then(crate::params::eth_line_of_key)
                .map(|i| {
                    let p = &self.eth_line_params[usize::from(i - 1)];
                    p.is_set() && p.role == crate::eth_lines::EthLineRole::CONSUMPTION_REGISTER
                })
                .unwrap_or(false);
        let window = |s: u64| (86_400..=7_776_000).contains(&s);
        let rules: [(bool, &str); 13] = [
            (
                lines && self.eth_line_params.iter().filter(|p| p.is_set()).any(|p| !p.valid_for(mirrors)),
                if mirrors {
                    "each set ethLine.<i> has a non-zero account and codeHash, a role of 4, 5 or 6 with rank 1 to 9 and positive share, or role 8 with rank 3 and share 1"
                } else {
                    "each set ethLine.<i> has a non-zero account and codeHash, a role of 4, 5 or 6, a rank from 1 to 9 and a share of at least 1"
                },
            ),
            (lines && self.max_eth_lines != crate::params::ETH_LINES, "maxEthLines is 32"),
            (
                has(k::ETH_LINE_PROOF_MS) && !(600_000..=86_400_000).contains(&self.eth_line_proof_ms),
                "ethLineProofMs from 600,000 to 86,400,000",
            ),
            (lines && self.eth_attest_window != 1, "ethAttestWindow is 1"),
            // Rule (5), which takes the place of 1.19's rule (10), with
            // ethAttestItemsMax at least 1: a cap of 0 would stop every
            // head.
            (
                lines
                    && (self.eth_attest_items_max == 0
                        || u32::from(self.eth_attest_items_max) + u32::from(self.tdh_attest_items_max) + 2 > max_items),
                "ethAttestItemsMax at least 1, and tdhAttestItemsMax and ethAttestItemsMax together at most SYSTEM's maxItems less 2",
            ),
            (has(k::OUTBOX_VALUE_REGISTER) && !register_ok, "outboxValueRegister is 0 or names a set line of role 6"),
            // The outbox's rule (2): a number, rule (3)'s bound at the
            // opening rule version's prices.
            (has(k::OUTBOX_END_TRIES) && self.outbox_end_tries > 6, "outboxEndTries is at most 6"),
            (
                has(k::OUTBOX_END_TRIES) && !crate::work::bridge::fits_max_tx_work(self),
                "the least maxWork of BRIDGE_LOCK and of BRIDGE_BURN, with the prepayment at outboxEndTries, is at most maxTxWork",
            ),
            (has(k::BRIDGE_WINDOW_SEC) && !window(self.bridge_window_sec), "bridgeWindowSec from 86,400 to 7,776,000"),
            (has(k::MAX_BRIDGE_LINES) && self.max_bridge_lines > crate::params::BRIDGE_LINES, "maxBridgeLines at most 8"),
            (has(k::MAX_LINE_CONTRACTS) && !contract_limit_ok, "maxLineContracts is 1"),
            (has(k::BRIDGE_MIN_DIVISOR) && self.bridge_min_divisor < 1_000, "bridgeMinDivisor at least 1,000"),
            (
                // The listed contracts where the rule set holds their keys: an
                // entry of a rule version no release knows reads rule version
                // 1's keys alone (3.3), whatever maxEthLines the entry before
                // left.
                (lines && self.eth_lines() && !self.eth_input())
                    || (self.bridge() && (!self.eth_lines() || !has(k::OUTBOX_VALUE_REGISTER) || !self.assets())),
                "the listed contracts only with the Ethereum input, and the bridge only with the listed contracts, the outbox and created assets",
            ),
        ];
        rules.iter().filter(|(broken, _)| *broken).map(|(_, why)| why.to_string()).collect()
    }

    /// `bridge_family_key_faults` as if the rule set held every key of the
    /// opening rule version, for tests before a row of the table registers
    /// the keys. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn bridge_family_faults_test_only(&self) -> Vec<String> {
        self.bridge_family_key_faults(&|_| true)
    }

    /// `bridge_family_faults_test_only` as if the rule set held every key of
    /// the opening rule version but `key`. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn bridge_family_faults_without_test_only(&self, key: u16) -> Vec<String> {
        self.bridge_family_key_faults(&|k| k != key)
    }

    /// The decision export's and the delivery jobs' rules (P61 1.31,
    /// "Decision export and delivery jobs", "The keys", the draft rules
    /// :15470-15501), after the outbox's (1) to (3)
    /// (`bridge_family_key_faults`), in the section's order and words, each
    /// where the rule set holds its key (`has`): (4) the open register 0 or
    /// a set line of role 6 other than the closed one; (5) the window's
    /// bounds; (6) the notice's most; (7) the claim window; (8) deliveryOpen
    /// 0 or 1, and at 1 the least maxWork of DECISION_EXPORT at the lookup's
    /// bound and of a first DELIVERY_JOB_FUND within maxTxWork, for the
    /// worst signer set a wallet with a policy can carry
    /// (`work::delivery::fits_max_tx_work`), which at the opening rule
    /// version's prices holds up to 6 tries; (9) the export's least notice,
    /// from 1.28's floor of a day to the notice's most; (10) a rule set that
    /// runs the four sets exportNoticeMinSec. An entry that leaves out a key
    /// its rule version registers is refused before this (3.3), so (10)
    /// is the keys' rule restated, for a rule set whose definition runs the
    /// four (`Rules::delivery`).
    fn delivery_key_faults(&self, has: &dyn Fn(u16) -> bool) -> Vec<String> {
        use crate::params as k;
        // The line's key by a checked sum: an entry's outboxOpenRegister may
        // be any uint16, and one past the 32 lines names no line.
        let open_ok = self.outbox_open_register == 0
            || (self.outbox_open_register != self.outbox_value_register
                && crate::params::ETH_LINE_BASE
                    .checked_add(self.outbox_open_register)
                    .and_then(crate::params::eth_line_of_key)
                    .map(|i| {
                        let p = &self.eth_line_params[usize::from(i - 1)];
                        p.is_set() && p.role == crate::eth_lines::EthLineRole::CONSUMPTION_REGISTER
                    })
                    .unwrap_or(false));
        let rules: [(bool, &str); 8] = [
            (
                has(k::OUTBOX_OPEN_REGISTER) && !open_ok,
                "outboxOpenRegister is 0, or names a set line of line role 6 other than outboxValueRegister",
            ),
            (
                has(k::OUTBOX_WINDOW_MIN_SEC)
                    && !(86_400 <= self.outbox_window_min_sec
                        && self.outbox_window_min_sec <= self.outbox_window_max_sec
                        && self.outbox_window_max_sec <= 7_776_000),
                "86,400 <= outboxWindowMinSec <= outboxWindowMaxSec <= 7,776,000",
            ),
            (
                has(k::OUTBOX_NOTICE_MAX_SEC) && self.outbox_notice_max_sec > 7_776_000,
                "outboxNoticeMaxSec at most 7,776,000",
            ),
            (
                has(k::EXPORT_CLAIM_WINDOW_MS) && !(86_400_000..=7_776_000_000).contains(&self.export_claim_window_ms),
                "exportClaimWindowMs from 86,400,000 to 7,776,000,000",
            ),
            (has(k::DELIVERY_OPEN) && self.delivery_open > 1, "deliveryOpen is 0 or 1"),
            (
                has(k::DELIVERY_OPEN) && self.delivery_open == 1 && !crate::work::delivery::fits_max_tx_work(self),
                "with deliveryOpen 1, the least maxWork of DECISION_EXPORT and of DELIVERY_JOB_FUND is at most maxTxWork",
            ),
            (
                has(k::EXPORT_NOTICE_MIN_SEC)
                    && !(86_400 <= self.export_notice_min_sec
                        && self.export_notice_min_sec <= self.outbox_notice_max_sec),
                "86,400 <= exportNoticeMinSec <= outboxNoticeMaxSec",
            ),
            (self.delivery() && !has(k::EXPORT_NOTICE_MIN_SEC), "the entry sets exportNoticeMinSec"),
        ];
        rules.iter().filter(|(broken, _)| *broken).map(|(_, why)| why.to_string()).collect()
    }

    /// `delivery_key_faults` as if the rule set held every key of the
    /// opening rule version, for tests before a row of the table registers
    /// the keys. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn delivery_faults_test_only(&self) -> Vec<String> {
        self.delivery_key_faults(&|_| true)
    }

    /// `delivery_faults_test_only` as if the rule set held every key of the
    /// opening rule version but `key`. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn delivery_faults_without_test_only(&self, key: u16) -> Vec<String> {
        self.delivery_key_faults(&|k| k != key)
    }

    /// Rule version 13's eleven rules (P61 "Ethereum input: rule version
    /// 13", "The keys"), in its order and its words, each where the rule set
    /// holds its keys (`has`): (1) ethChainId; (2) ethStart; (3)
    /// ethMinAgeMs; (4) ethKnownUntil over ethStart's timestamp; (5) the two
    /// keep times; (6) maxEthStepBytes, so a largest step with one signature
    /// fits; (7) ethInputFrozen; (8) ethGridBlocks; (9) ethAttestWindow, so
    /// EthClean holds a whole window of dead pairs beside the live one; (10)
    /// ethGridBlocks x ethAttestWindow at most 8,191, so every block between
    /// two heads, or between the start and the first head, is in EIP-2935's
    /// window of the later one; (11) ethAttestItemsMax, so the apply fits
    /// beside the attestations. The first that fails only.
    fn eth_key_faults(&self, has: &dyn Fn(u16) -> bool) -> Vec<String> {
        use crate::params as k;
        let st = &self.eth_start;
        let keep = |ms: u64| (3_600_000..=2_592_000_000).contains(&ms);
        let max_items = u32::from(self.section_cap(SECTION_SYSTEM).max_items);
        let step_top = (self.max_tx_bytes as u64).saturating_sub(363);
        let rules: [(bool, &str); 11] = [
            (has(k::ETH_CHAIN_ID) && self.eth_chain_id == 0, "ethChainId above 0"),
            (
                has(k::ETH_START) && (st.number == 0 || st.hash == [0; 32] || st.timestamp == 0),
                "ethStart's number, hash and timestamp not zero",
            ),
            (has(k::ETH_MIN_AGE_MS) && self.eth_min_age_ms > 86_400_000, "ethMinAgeMs at most 86,400,000"),
            (
                has(k::ETH_KNOWN_UNTIL) && has(k::ETH_START) && self.eth_known_until <= st.timestamp,
                "ethKnownUntil above ethStart's timestamp",
            ),
            (
                (has(k::ETH_HEADER_KEEP_MS) && !keep(self.eth_header_keep_ms))
                    || (has(k::ETH_PROOF_KEEP_MS) && !keep(self.eth_proof_keep_ms)),
                "ethHeaderKeepMs and ethProofKeepMs from 3,600,000 to 2,592,000,000",
            ),
            (
                has(k::MAX_ETH_STEP_BYTES) && !(532..=step_top).contains(&u64::from(self.max_eth_step_bytes)),
                "maxEthStepBytes from 532 to maxTxBytes less 363",
            ),
            (has(k::ETH_INPUT_FROZEN) && self.eth_input_frozen > 1, "ethInputFrozen 0 or 1"),
            (has(k::ETH_GRID_BLOCKS) && !(1..=8_191).contains(&self.eth_grid_blocks), "ethGridBlocks from 1 to 8,191"),
            (has(k::ETH_ATTEST_WINDOW) && !(1..=32).contains(&self.eth_attest_window), "ethAttestWindow from 1 to 32"),
            (
                has(k::ETH_GRID_BLOCKS)
                    && has(k::ETH_ATTEST_WINDOW)
                    && u64::from(self.eth_grid_blocks) * u64::from(self.eth_attest_window) > 8_191,
                "ethGridBlocks x ethAttestWindow at most 8,191",
            ),
            // From rule version 18, where the rule set holds its keys, the
            // listed contracts' rule (5) takes this rule's place
            // (`bridge_family_key_faults`).
            (
                has(k::ETH_ATTEST_ITEMS_MAX)
                    && !has(k::MAX_ETH_LINES)
                    && (self.eth_attest_items_max == 0
                        || u32::from(self.eth_attest_items_max) + u32::from(self.tdh_attest_items_max) >= max_items),
                "ethAttestItemsMax from 1, and with tdhAttestItemsMax below SYSTEM's maxItems",
            ),
        ];
        // The first that fails, as the reference's `rule_set_errors` gives it
        // (a grid of 8,192 breaks rules 8 and 10 and is refused by 8).
        rules.iter().find(|(broken, _)| *broken).map(|(_, why)| why.to_string()).into_iter().collect()
    }

    /// `eth_key_faults` as if the rule set held every key of rule version
    /// 13 and none of rule version 18's listed contracts: the eleven rules
    /// over its values, for tests before a row of the table registers the
    /// keys. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn eth_faults_test_only(&self) -> Vec<String> {
        self.eth_key_faults(&|k| !crate::params::KEYS_ETHLINES.contains(&k))
    }
}

/// The operations of rule version 1 (CHAIN-SPEC 1.3): names, transfers,
/// REP and NIC, session grants, profiles and nonce skips; shared accounts
/// and their proposals (1.9, 1.12), pending credits (1.10), payout routes
/// (1.11), award delivery (1.13), and a held identity's KEEP and LEAVE
/// (5.7).
pub const FIRST_SET: [u16; 21] = [
    code::IDENTITY_CREATE,
    code::PROFILE_REPLACE,
    code::HANDLE_CLAIM,
    code::NONCE_SKIP,
    code::CAPABILITY_GRANT,
    code::CAPABILITY_REVOKE,
    code::RATING_SET,
    code::BALANCE_TRANSFER,
    code::POLICY_SET,
    code::RECOVERY_START,
    code::PROPOSAL_CREATE,
    code::PROPOSAL_APPROVE,
    code::SHARED_CREATE,
    code::POLICY_CANCEL,
    code::PROPOSAL_EXECUTE,
    code::PAYOUT_SET,
    code::PENDING_CLAIM,
    code::AWARD_DELIVERY_SET,
    code::AWARD_CLAIM,
    code::IDENTITY_KEEP,
    code::IDENTITY_LEAVE,
];

/// Rule version 1's wallet-only operations (CHAIN-SPEC 1.3's signer
/// column): every operation but PROFILE_REPLACE and RATING_SET, which a
/// session key signs within its grant, and NONCE_SKIP and
/// CAPABILITY_REVOKE, which it signs for its own namespaces and grant.
pub const WALLET_ONLY_V1: [u16; 17] = [
    code::IDENTITY_CREATE,
    code::HANDLE_CLAIM,
    code::POLICY_SET,
    code::RECOVERY_START,
    code::PROPOSAL_CREATE,
    code::PROPOSAL_APPROVE,
    code::SHARED_CREATE,
    code::POLICY_CANCEL,
    code::PROPOSAL_EXECUTE,
    code::CAPABILITY_GRANT,
    code::BALANCE_TRANSFER,
    code::PAYOUT_SET,
    code::PENDING_CLAIM,
    code::AWARD_DELIVERY_SET,
    code::AWARD_CLAIM,
    code::IDENTITY_KEEP,
    code::IDENTITY_LEAVE,
];

#[cfg(test)]
mod tests {
    #[test]
    fn no_row_before_proposals_governs_a_bound_wallets_delegations() {
        // Rule version 10's E29 rule: off for every row of the first chain
        // through 9 and the shared accounts row's preview; on once proposals
        // run beside identity policies, as row 10 and the switch after it
        // run them.
        let mut r = super::Rules::multisig_preview([1; 32]);
        assert!(r.identity_policies() && !r.bound_delegations_governed());
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let mut at = r.clone();
            at.define(crate::versions::definition(v).unwrap());
            assert_eq!(at.bound_delegations_governed(), v >= 10, "rule version {v}");
        }
        let mut d = crate::versions::Definition::of(&r);
        d.ops.push((crate::ops::code::PROPOSAL_CREATE, 1));
        r.define(&d);
        assert!(r.bound_delegations_governed());
    }

    use super::*;

    /// The test rule sets' registry tags (`RuleSet`'s second field on the
    /// first chain's rule set) are non-zero and distinct: a registry is
    /// found by its tag alone, so two rule sets sharing one would read each
    /// other's keys.
    #[test]
    fn the_test_registry_tags_are_distinct() {
        let tags = [
            HANDLES_OVER_ROW_7,
            PTDH_OVER_ROW_7,
            PTDH_OVER_ROW_8,
            AI_MODELS_PREVIEW,
            AI_OVER_ROW_9,
            HANDLE_FIXES_AT_11,
            AI_CHANNELS_PREVIEW,
            CHAMPIONS_PREVIEW,
            EXPORT_PREVIEW,
            OUTBOX_PREVIEW,
            POOLS_PREVIEW,
            rule19::RETIRED_TAG,
        ];
        for (i, t) in tags.iter().enumerate() {
            assert_ne!(*t, 0, "tag {i}");
            assert!(!tags[..i].contains(t), "tag 0x{t:02X} twice");
        }
        for r in [
            Rules::ai_preview([3; 32]),
            Rules::ai_models_preview([3; 32]),
            Rules::outbox_preview([3; 32]),
            Rules::pools_preview([3; 32]),
        ] {
            assert!(tags.contains(&r.rule_set.log_keys()));
        }
        // The outbox's preview holds outboxValueRegister; the export's, under
        // it, does not.
        let key = crate::params::OUTBOX_VALUE_REGISTER;
        assert!(Rules::outbox_preview([3; 32]).holds_key(key) && !Rules::export_preview([3; 32]).holds_key(key));
        // The pools' preview holds their two keys; the export's does not.
        for key in crate::params::KEYS_POOLS {
            assert!(Rules::pools_preview([3; 32]).holds_key(key) && !Rules::export_preview([3; 32]).holds_key(key));
        }
        let stand_in = Rules::v1([3; 32]).into_handle_fixes_stand_in();
        assert_eq!(stand_in.rule_set.log_keys(), HANDLE_FIXES_AT_11);
    }

    /// A fee resource for the table below.
    fn res(kind: u8, section_id: u16, target_per_slot: u64, max_per_block: u64) -> FeeResourceParams {
        FeeResourceParams { kind, section_id, target_per_slot, max_per_block, min_base_fee: 1, change_denominator: 8 }
    }

    /// 8.5's sizes from FAULTS' bytes, at the edges a
    /// vector's clock may set: kind 3's keys, as many 164-byte
    /// registrations as fit beside the item's 6 fixed bytes; kind 4's data,
    /// the bytes less those 6 and at most 4,080. And a slot's seats, the
    /// roster limit over the epoch's slots, rounded up.
    #[test]
    fn eight_fives_sizes_from_the_rule_values() {
        let mut r = Rules::v1([7; 32]);
        for (bytes, keys, part) in [
            (4_096, 24, 4_080),
            (4_086, 24, 4_080),
            (4_085, 24, 4_079),
            (3_942, 24, 3_936),
            (3_941, 23, 3_935),
            (170, 1, 164),
            (169, 0, 163),
            (6, 0, 0),
            (0, 0, 0),
        ] {
            r.section_caps[4].max_bytes = bytes;
            assert_eq!((r.faults_bytes(), r.max_registrations(), r.part_bytes()), (u64::from(bytes), keys, part));
        }
        let mut r = Rules::v1([7; 32]);
        assert_eq!((r.max_roster_keys, r.slots_per_epoch, r.seats()), (13_796, 8, 1_725));
        for (keys, seats) in [(13_800, 1_725), (13_801, 1_726), (1, 1), (0, 0)] {
            r.max_roster_keys = keys;
            assert_eq!(r.seats(), seats, "{keys}");
        }
    }

    /// 3.2's seats rule, its bundle half implied by its description half
    /// over the whole valid range: every maxRosterKeys from 1 to 32,000
    /// and every slotsPerEpoch the rules allow, as many as divide a UTC day
    /// at some slotMs (the 95 divisors of 86,400 a uint16 holds), with
    /// FAULTS at its fixed 4,096 bytes. Wherever the largest description
    /// fits 16 parts, the largest bundle fits 64 chunks: at most 391,108
    /// bytes, 24 chunks, at 1,913 keys and an epoch of one slot. So the
    /// bundle check can't fail alone, and a mutant without it survives.
    #[test]
    fn the_seats_rules_bundle_half_follows() {
        use crate::consensus::{CHUNK_BYTES, MAX_CHUNKS, MAX_PARTS, PART_DATA_MAX};
        let mut r = Rules::v1([7; 32]);
        assert_eq!(r.faults_bytes(), 4_096);
        // slotsPerEpoch the epoch rule passes at slotMs 1 s; any other
        // slotMs, whole seconds, allows a subset of these.
        r.slot_ms = 1_000;
        let epochs: Vec<u16> = (1..=u16::MAX)
            .filter(|&spe| {
                r.slots_per_epoch = spe;
                !r.faults_test_only().iter().any(|f| f == "an epoch divides a UTC day")
            })
            .collect();
        assert_eq!(epochs.len(), 95);
        assert!(epochs.iter().all(|&spe| 86_400 % u32::from(spe) == 0));
        let (parts, chunks) = (i128::from(MAX_PARTS * PART_DATA_MAX), i128::from(MAX_CHUNKS * CHUNK_BYTES));
        let (mut fit, mut top) = (0, (0, 0, 0));
        for &spe in &epochs {
            r.slots_per_epoch = spe;
            for keys in 1..=32_000 {
                r.max_roster_keys = keys;
                if r.largest_description_bytes() <= parts {
                    let bundle = r.largest_bundle_bytes();
                    assert!(bundle <= chunks, "{keys} keys, slotsPerEpoch {spe}: {bundle} bytes");
                    fit += 1;
                    top = top.max((bundle, keys, spe));
                }
            }
        }
        assert_eq!((fit, top), (2_824_227, (391_108, 1_913, 1)));
        assert_eq!((top.0 as u64).div_ceil(CHUNK_BYTES), 24);
    }

    /// 7.5's walk at a seat and over the roster (the reference's
    /// `seat_walk` and `roster_walk`), at walks of
    /// several days after walks of others: key churn and account churn
    /// each, the seat at the larger, and W(L).
    #[test]
    fn the_walk_at_a_seat_and_over_the_roster() {
        let r = Rules::v1([7; 32]);
        for (days, prev, key, account, walk) in [
            (1, 1, 120_900, 143_100, 2_070_111_600u128),
            (2, 1, 161_400, 237_400, 3_488_290_400),
            (1, 2, 150_500, 194_900, 2_784_744_400),
            (20, 1, 863_400, 1_907_800, 32_287_368_800),
            (7, 20, 918_800, 1_685_600, 24_373_417_600),
            (1, 20, 683_300, 1_127_300, 15_648_134_800),
            (3, 6, 348_400, 589_200, 8_480_251_200),
        ] {
            let s = r.seat_walk(days, Some(prev));
            assert_eq!((s.key_churn, s.account_churn, s.seat), (key, account, key.max(account)), "{days} after {prev}");
            assert_eq!(r.roster_walk(days, Some(prev)), walk, "{days} after {prev}");
        }
        assert_eq!(r.seat_walk(2, None), r.seat_walk(2, Some(2)));
    }

    /// 8.3's commit term for 7.5's best-effort walk:
    /// its share, 13.5% of a block's 2,000,000 RU of system budget; its
    /// units, as many as the share starts at an account's turn each and at
    /// most `systemChunkItems`, every one but the last a removal of 6, the
    /// last a settle of 8, and OffRosterWalk once.
    #[test]
    fn the_off_roster_walks_commit_records() {
        let mut r = Rules::v1([7; 32]);
        assert_eq!((r.system_work_ru(), r.off_roster_share()), (2_000_000, Some(270_000)));
        assert_eq!(r.system_commit_records().1.off_roster, 19 * 6 + 8 + 1);
        r.system_chunk_items = 5;
        assert_eq!(r.system_commit_records().1.off_roster, 5 * 6 + 8 + 1);
        r.system_chunk_items = 1_024;
        r.off_roster_work_bps = 10_000;
        assert_eq!(r.system_commit_records().1.off_roster, (1 + 2_000_000 / 14_800) * 6 + 9);
    }

    /// The share at its bound: at 3.2's range ends, 10,000 and 10,000, it
    /// is all of `maxRu`, a u64 even at u64::MAX; past them it can pass a
    /// u64 and is refused, and the commit rule then counts every unit
    /// systemChunkItems allows.
    #[test]
    fn the_off_roster_share_at_its_bound() {
        let mut r = Rules::v1([7; 32]);
        let txs = usize::from(SECTION_TXS) - 1;
        r.section_caps[txs].max_ru = u64::MAX;
        (r.off_roster_work_bps, r.system_work_bps) = (10_000, 10_000);
        assert_eq!(r.off_roster_share(), Some(u64::MAX));
        (r.off_roster_work_bps, r.system_work_bps) = (10_001, 10_000);
        assert_eq!(r.off_roster_share(), None);
        (r.off_roster_work_bps, r.system_work_bps) = (u16::MAX, u16::MAX);
        assert_eq!(r.off_roster_share(), None);
        (r.off_roster_work_bps, r.system_work_bps) = (u16::MAX, 10_000);
        assert_eq!(r.off_roster_share(), None);
        assert_eq!(r.system_commit_records().1.off_roster, u64::from(r.system_chunk_items) * 6 + 9);
        assert!(!r.faults().is_empty(), "rule_faults refuses such a rule set");
    }

    /// The system budget at its bound: at systemWorkBps 10,000 it is all
    /// of TXS's RU maximum, a u64 even at u64::MAX. Past the cap it would
    /// pass a u64: a debug build stops, and a release build saturates.
    #[test]
    fn the_system_budget_at_its_bound() {
        let mut r = Rules::v1([7; 32]);
        r.section_caps[usize::from(SECTION_TXS) - 1].max_ru = u64::MAX;
        r.system_work_bps = 10_000;
        assert_eq!(r.system_work_ru(), u64::MAX);
        r.section_caps[usize::from(SECTION_TXS) - 1].max_ru = 20_000_000;
        r.system_work_bps = u16::MAX;
        assert_eq!(r.system_work_ru(), 20_000_000 * u64::from(u16::MAX) / 10_000, "past the cap, within a u64");
    }

    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "a system budget past a u64"))]
    fn a_system_budget_past_a_u64_saturates() {
        let mut r = Rules::v1([7; 32]);
        r.section_caps[usize::from(SECTION_TXS) - 1].max_ru = u64::MAX;
        r.system_work_bps = 10_001;
        assert_eq!(r.system_work_ru(), u64::MAX);
    }

    /// Every rule `faults` checks, each broken alone from rule version 1:
    /// `faults` gives exactly its message, or the messages a value that
    /// breaks it must break with it. Removing any rule's check fails its
    /// row.
    #[test]
    fn every_rule_of_3_2_has_its_fault() {
        type Case = (fn(&mut Rules), &'static [&'static str]);
        let cases: Vec<Case> = vec![
            (|r| r.slots_per_epoch = 0, &["slotsPerEpoch at least 1"]),
            (|r| r.slot_ms = 0, &["slotMs is a whole number of seconds, at least 1 s"]),
            (
                |r| r.slot_ms = 30_500,
                &["slotMs is a whole number of seconds, at least 1 s", "an epoch divides a UTC day"],
            ),
            (|r| r.slot_ms = 31_000, &["an epoch divides a UTC day"]),
            (|r| r.block_send_ms = 0, &["0 < blockSend < voteDeadline < slot"]),
            (|r| r.vote_deadline_ms = 30_000, &["0 < blockSend < voteDeadline < slot"]),
            (|r| (r.finality_num, r.finality_den) = (1, 2), &["2/3 <= finality threshold < 1"]),
            (|r| (r.finality_num, r.finality_den) = (3, 3), &["2/3 <= finality threshold < 1"]),
            (|r| r.floor_num = 0, &["0 < floor <= 1"]),
            (|r| r.floor_num = 3, &["0 < floor <= 1"]),
            (|r| r.cap_bps = 10_001, &["capBps at most 10,000"]),
            (|r| r.proposer_share_bps = 10_001, &["proposerShareBps at most 10,000"]),
            (|r| r.system_work_bps = 10_001, &["systemWorkBps at most 10,000"]),
            (|r| r.proposer_boost_window_bps = 10_001, &["proposerBoostWindowBps at most 10,000"]),
            (|r| r.proposer_boost_pct = 101, &["proposerBoostPct at most 100"]),
            (|r| r.block_max_home_bytes = 16_385, &["blockMaxHomeBytes <= blockMaxBytes"]),
            (
                |r| r.max_tx_bytes = 16_385,
                &[
                    "maxTxBytes <= blockMaxBytes",
                    "txTopicMaxItems positive and txTopicMaxBytes at least maxTxBytes, so one transaction fits a message (3.5)",
                ],
            ),
            (
                |r| {
                    r.section_caps[5].max_bytes = 15_761;
                    r.fee_resources[0].1.max_per_block = 15_761;
                },
                &["TXS maxBytes + 624 <= blockMaxBytes"],
            ),
            (|r| r.consensus_reserve_bytes = 15_761, &["consensusReserveBytes + 624 <= blockMaxBytes"]),
            (|r| r.vote_inclusion_epochs = 0, &["voteInclusionEpochs positive"]),
            (|r| r.system_chunk_items = 0, &["systemChunkItems positive"]),
            (|r| r.max_validity_ms = 0, &["maxValidityMs positive"]),
            (|r| r.randao_keep_ms = 0, &["randaoKeepMs positive", "the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)", "randaoKeepMs at least an epoch"]),
            (|r| r.section_caps[0].max_items = 2, &["CONTEXT holds exactly one item and TXS is open"]),
            (
                |r| {
                    r.section_caps[5].max_items = 0;
                },
                &["CONTEXT holds exactly one item and TXS is open"],
            ),
            (
                |r| {
                    let more = (3..=9).map(|id| (id, res(KIND_BYTES, 3, 3_072, 6_144)));
                    r.fee_resources.extend(more);
                },
                &[
                    "at most 8 fee resources, the most header field 13 lists",
                    "one bytes and one RU resource for TXS; no duplicates",
                ],
            ),
            (
                |r| r.fee_resources.push((3, r.fee_resources[0].1)),
                &["one bytes and one RU resource for TXS; no duplicates"],
            ),
            (|r| r.fee_resources.push((3, res(3, SECTION_TXS, 8_192, 15_760))), &["fee resource 3: kind 1 or 2"]),
            (
                |r| r.fee_resources.push((3, res(KIND_BYTES, 13, 8_192, 15_760))),
                &[
                    "fee resource 3: a body section the rule version defines",
                    "a section's maxBytes equals its resource's maximum",
                ],
            ),
            (|r| r.fee_resources[1].1.min_base_fee = 0, &["fee resource 2 bounds"]),
            (|r| r.fee_resources[1].1.change_denominator = 0, &["fee resource 2 bounds"]),
            (
                |r| r.fee_resources[1].1.target_per_slot = 0,
                &["fee resource 2 bounds", "fee resource 2: maximum at most twice the target"],
            ),
            (
                |r| r.fee_resources[1].1.target_per_slot = 9_999_999,
                &["fee resource 2: maximum at most twice the target"],
            ),
            (
                |r| {
                    r.section_caps[2].max_bytes = 16_385;
                    r.fee_resources.push((3, res(KIND_BYTES, 3, 8_193, 16_385)));
                },
                &["fee resource 3: bytes above blockMaxBytes"],
            ),
            (|r| r.max_tx_work = 20_000_001, &["maxTxWork <= the TXS RU maximum"]),
            (
                |r| r.max_tx_work = MIN_MAX_TX_WORK - 1,
                &["maxTxWork at least 5,800,000, so the worst legitimate transactions fit"],
            ),
            (|r| r.section_caps[5].max_ru = 19_999_999, &["a section's maxRu equals its resource's maximum"]),
            (
                |r| r.max_payout_recipients = 59,
                &["maxPayoutRecipients from 1 to 58, so a route's current and next fit one value"],
            ),
            (
                |r| r.max_payout_recipients = 0,
                &["maxPayoutRecipients from 1 to 58, so a route's current and next fit one value"],
            ),
            (|r| r.max_payout_credits = 31, &["maxPayoutCredits at least maxPayoutRecipients"]),
            (
                |r| r.tx_topic_max_items = 0,
                &["txTopicMaxItems positive and txTopicMaxBytes at least maxTxBytes, so one transaction fits a message (3.5)"],
            ),
            (
                |r| r.tx_topic_max_bytes = 4_095,
                &["txTopicMaxItems positive and txTopicMaxBytes at least maxTxBytes, so one transaction fits a message (3.5)"],
            ),
            (|r| r.system_work_bps = 0, &["systemWorkBps positive"]),
            (
                |r| r.max_validator_keys_per_account = 0,
                &["maxValidatorKeysPerAccount from 1 to 64, an authorization's CE key list (8.1)"],
            ),
            (
                |r| {
                    r.max_validator_keys_per_account = 65;
                    r.section_caps[3].max_bytes = 10_000;
                },
                &["maxValidatorKeysPerAccount from 1 to 64, an authorization's CE key list (8.1)"],
            ),
            (
                |r| r.max_validator_keys_per_account = 39,
                &["an authorization of maxValidatorKeysPerAccount keys fits AUTH's maxBytes (8.1)"],
            ),
            (
                |r| r.max_committees_per_slot = 17,
                &["maxCommitteesPerSlot at most 16, the bits of a vote item's committee field (8.3)"],
            ),
            (
                |r| r.committee_cap = 257,
                &["committeeCap x maxCommitteesPerSlot at most 4,096, a vote item's counts (8.3)"],
            ),
            (|r| r.max_roster_keys = 0, &["maxRosterKeys from 1 to the committee seats of an epoch and to 32,000 (8.2)"]),
            (
                |r| {
                    // At 1,000 its day passes 3.2's 70% too, so it sets
                    // 10,000 and fails its own rule alone (3.7).
                    (r.max_roster_keys, r.system_work_bps) = (25_601, 10_000);
                    r.section_caps[2].max_bytes = 8_000;
                },
                &[
                    "8.5's largest description within 16 parts and its largest bundle within 64 chunks",
                    "maxRosterKeys from 1 to the committee seats of an epoch and to 32,000 (8.2)",
                ],
            ),
            (
                |r| {
                    (r.max_roster_keys, r.system_work_bps) = (32_001, 10_000);
                    (r.committee_cap, r.slots_per_epoch) = (256, 16);
                    r.section_caps[2].max_bytes = 8_000;
                },
                &[
                    "8.5's largest description within 16 parts and its largest bundle within 64 chunks",
                    "maxRosterKeys from 1 to the committee seats of an epoch and to 32,000 (8.2)",
                ],
            ),
            (
                |r| (r.max_roster_keys, r.system_work_bps) = (23_600, 10_000),
                &["8.5's largest description within 16 parts and its largest bundle within 64 chunks", "a slot's whole vote fits one VOTES item (8.3)"],
            ),
            // 3.2: FAULTS at 4 items and 4,096 bytes, the most
            // a vector's schedule may hold too, and one key past 8.5's
            // seats edge (vector seatsEdge, 14,920), 1,866 seats, whose
            // largest description passes 16 parts.
            (|r| r.section_caps[4].max_items = 3, &["sectionCap.5 at 4 items and 4,096 bytes (8.5)"]),
            (|r| r.section_caps[4].max_items = 5, &["sectionCap.5 at 4 items and 4,096 bytes (8.5)"]),
            (|r| r.section_caps[4].max_bytes = 4_097, &["sectionCap.5 at 4 items and 4,096 bytes (8.5)"]),
            (|r| r.max_roster_keys = 14_921, &["8.5's largest description within 16 parts and its largest bundle within 64 chunks"]),
            (
                |r| r.roster_fix_ms = r.tdh_apply_from_ms,
                &["rosterFixMs after tdhApplyFromMs, and an epoch before the day ends (8.1)"],
            ),
            (
                |r| r.roster_fix_ms = 86_400_000 - 240_000 + 1,
                &[
                    "rosterFixMs after tdhApplyFromMs, and an epoch before the day ends (8.1)",
                    "rosterFixMs + an epoch <= activeWindowMs < leaseMs <= 365 days, so the anchor's accounts are active at day N0 + 1's fix and the sums fit (8.1)",
                ],
            ),
            (
                |r| r.fault_window_days = 6,
                &["the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)"],
            ),
            (|r| r.incident_ladder.first = 0, &["incidentLadder: 0 < first <= second <= third, and a look-back (8.5)"]),
            (|r| r.incident_ladder.second = 29, &["incidentLadder: 0 < first <= second <= third, and a look-back (8.5)"]),
            (|r| r.incident_ladder.third = 364, &["incidentLadder: 0 < first <= second <= third, and a look-back (8.5)"]),
            (
                |r| r.incident_ladder.lookback_days = 0,
                &["incidentLadder: 0 < first <= second <= third, and a look-back (8.5)"],
            ),
            (
                |r| r.active_window_ms = 79_200_000 + 240_000 - 1,
                &["rosterFixMs + an epoch <= activeWindowMs < leaseMs <= 365 days, so the anchor's accounts are active at day N0 + 1's fix and the sums fit (8.1)"],
            ),
            (
                |r| r.lease_ms = r.active_window_ms,
                &["rosterFixMs + an epoch <= activeWindowMs < leaseMs <= 365 days, so the anchor's accounts are active at day N0 + 1's fix and the sums fit (8.1)"],
            ),
            (
                |r| r.lease_ms = MAX_DELAY_MS + 1,
                &["rosterFixMs + an epoch <= activeWindowMs < leaseMs <= 365 days, so the anchor's accounts are active at day N0 + 1's fix and the sums fit (8.1)"],
            ),
            (|r| r.fault_exclusion_from = 3, &["faultExclusionFrom 0, 1 or 2 (8.5)"]),
            (|r| r.safety_exclusion = 2, &["safetyExclusion 0 or 1 (8.5)"]),
            (|r| r.committee_cap = 0, &["committee cap and count positive", "maxRosterKeys from 1 to the committee seats of an epoch and to 32,000 (8.2)"]),
            (|r| r.max_committees_per_slot = 0, &["committee cap and count positive", "maxRosterKeys from 1 to the committee seats of an epoch and to 32,000 (8.2)"]),
            (|r| r.fork_choice_version = 2, &["forkChoiceVersion and issuanceRule defined"]),
            (|r| r.issuance_rule = 2, &["forkChoiceVersion and issuanceRule defined"]),
            (|r| r.section_caps[0].max_bytes = 127, &["CONTEXT maxBytes at least 128"]),
            (|r| r.section_caps[2].max_ru = 1, &["maxRu zero outside TXS"]),
            (|r| r.randao_keep_ms = 239_999, &["the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)", "randaoKeepMs at least an epoch"]),
            (
                |r| r.vote_inclusion_epochs = 361,
                &["voteInclusionEpochs epochs at most a day, so a day's votes end within the next day (7.3)"],
            ),
            (|r| r.fee_resources[0].1.min_base_fee = SUPPLY_CAP + 1, &["fee resource 1: floor at most 21e27"]),
            (|r| r.vest_divisor = 0, &["vestDivisor positive"]),
            (|r| r.vest_dust = 0, &["vestDust positive"]),
            (|r| r.fees_vest = true, &["feesVest false: rule version 1 defines no vested fees"]),
            (|r| r.max_settle_credits = 1_023, &["maxSettleCredits at least maxPayoutCredits"]),
            (|r| r.payout_credit_fee = SUPPLY_CAP + 1, &["payoutCreditFee at most 21e27"]),
            (|r| r.off_roster_settle_days = 0, &["offRosterSettleDays from 1 to 31 (7.5)"]),
            (|r| r.off_roster_settle_days = 32, &["offRosterSettleDays from 1 to 31 (7.5)"]),
            (|r| r.off_roster_work_bps = 0, &["offRosterWorkBps from 1 to 10,000 (7.5)"]),
            (|r| r.off_roster_work_bps = 10_001, &["offRosterWorkBps from 1 to 10,000 (7.5)"]),
            (|r| r.currency_asset = [7; 32], &["currencyAsset $fake6529's or $6529's assetId (3.2)"]),
            (
                |r| r.tdh_apply_from_ms = 86_400_000,
                &["rosterFixMs after tdhApplyFromMs, and an epoch before the day ends (8.1)", "tdhApplyFromMs within the day"],
            ),
            (|r| r.min_tx_rule_version = 0, &["1 <= minTxRuleVersion <= ruleVersion"]),
            (|r| r.min_tx_rule_version = 2, &["1 <= minTxRuleVersion <= ruleVersion"]),
        ];
        // The [L] keys' rules: rule set L's alone, which registers them.
        let later_cases: Vec<Case> = vec![
            (|r| r.max_pending_per_sender = 0, &["maxPendingPerSender positive"]),
            (|r| r.max_pending_per_recipient = 0, &["maxPendingPerRecipient positive"]),
            (|r| r.min_pending_amount = 0, &["minPendingAmount positive"]),
            (|r| r.policy_fee_per_day = 0, &["policyFeePerDay positive"]),
            (|r| r.pending_expiry_ms = DAY_MS - 1, &["pendingExpiryMs from a day to 365 days"]),
            (|r| r.recovery_delay_ms = MAX_DELAY_MS + 1, &["recoveryDelayMs from a day to 365 days"]),
            (|r| r.policy_delay_ms = DAY_MS - 1, &["policyDelayMs from a day to 365 days"]),
            (|r| r.max_shared_members = 17, &["maxSharedMembers from 1 to 16, the signature list's room"]),
            (|r| r.max_shared_members = 0, &["maxSharedMembers from 1 to 16, the signature list's room"]),
            (|r| r.max_proposal_ms = DAY_MS - 1, &["maxProposalMs at least a day, maxOpenProposals positive"]),
            (|r| r.max_open_proposals = 0, &["maxProposalMs at least a day, maxOpenProposals positive"]),
            (|r| r.max_wallets_per_identity = 3, &["maxWalletsPerIdentity from 4 (Ethereum's limit) to 16"]),
            (|r| r.max_wallets_per_identity = 17, &["maxWalletsPerIdentity from 4 (Ethereum's limit) to 16"]),
            (|r| r.senior_days = 0, &["seniorDays positive, keepWaitMs at least a day, maxMergedAliases from 1 to 8"]),
            (
                |r| r.keep_wait_ms = DAY_MS - 1,
                &["seniorDays positive, keepWaitMs at least a day, maxMergedAliases from 1 to 8"],
            ),
            (
                |r| r.max_merged_aliases = 9,
                &["seniorDays positive, keepWaitMs at least a day, maxMergedAliases from 1 to 8"],
            ),
            (
                |r| r.max_merged_aliases = 0,
                &["seniorDays positive, keepWaitMs at least a day, maxMergedAliases from 1 to 8"],
            ),
            (|r| r.max_rep_reads = 0, &["maxRepReads from 1 to 256"]),
            (|r| r.max_rep_reads = 257, &["maxRepReads from 1 to 256"]),
        ];
        let v1 = Rules::v1([7; 32]);
        let l = Rules::with_later_ops([7; 32]);
        assert_eq!(v1.faults(), Vec::<String>::new());
        // Rule set L's own values keep every rule its schedules are checked
        // by (`faults_test_only`, as the reference's L harness); `faults`
        // holds it to 3.2's system rules too, which its 250 bps does not
        // meet (spec_system_budget's rule_set_l_against_the_reference).
        assert_eq!(l.faults_test_only(), Vec::<String>::new());
        let budget = "systemWorkBps holds the worst day's system work within 70% of the day's system budget (3.2)";
        assert_eq!(l.faults(), [budget]);
        // issuanceStartDay's rule relates entries now (3.4 rule 6,
        // `Schedule::check`): the argument is not read.
        let moved = Rules { issuance_start_day: 20_770, ..v1.clone() };
        assert_eq!(moved.faults(), Vec::<String>::new(), "entry 0 sets it");
        assert_eq!(moved.faults_after_entry_0(Some(20_769)), Vec::<String>::new());
        for (i, (break_it, want)) in cases.iter().enumerate() {
            for base in [&v1, &l] {
                let mut r = base.clone();
                break_it(&mut r);
                let got = if base.rule_set.is_l() { r.faults_test_only() } else { r.faults() };
                assert_eq!(got, *want, "case {i}, rule set L {}", base.rule_set.is_l());
                assert!(!r.values_valid(), "case {i}");
            }
        }
        for (i, (break_it, want)) in later_cases.iter().enumerate() {
            let mut r = l.clone();
            break_it(&mut r);
            assert_eq!(r.faults_test_only(), *want, "[L] case {i}");
            // Rule version 1 registers no [L] key, so their values break
            // nothing there.
            let mut r = v1.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "[L] case {i} under rule version 1");
        }
        // 3.2's system-budget and commit rules (draft I, draft F), which
        // `faults` holds every rule set to and the test-only check, a
        // vector's own clock's and rule set L's schedules', leaves out. At
        // 800 the worst day passes 70% (900 is the least, 3.2's table);
        // 1,792 units a block is one past the commit rule's edge (1,791 at
        // draft L, 14.3 us a record). And 3.2's
        // FAULTS bytes, 4,096 exactly, which a vector's clock may
        // hold fewer of.
        let v1_cases: Vec<Case> = vec![
            (|r| r.section_caps[4].max_bytes = 4_095, &["sectionCap.5 at 4 items and 4,096 bytes (8.5)"]),
            (
                |r| r.system_work_bps = 800,
                &["systemWorkBps holds the worst day's system work within 70% of the day's system budget (3.2)"],
            ),
            (|r| r.system_chunk_items = 1_792, &["a block's system commit at most 2% of the vote deadline (3.2, 8.3)"]),
        ];
        // Rule version 3's value rules (3.2), which only a rule
        // set whose rule version registers proposerWindowEpochs and vestRule
        // meets: from rule version 1's values at rule version 3 with its
        // entry's vestDivisor and offRosterWorkBps, 90 and 2,000, so a
        // vestRule 2 case meets the divisor's range and the walk's rate. Each case gives its fault alone: neither key's
        // guard stands, their code being in (M3, M4b).
        let v3 = Rules { version: LIVENESS_RULE_VERSION, vest_divisor: 90, off_roster_work_bps: 2_000, ..v1.clone() };
        assert_eq!(v3.faults(), Vec::<String>::new());
        let v3_cases: Vec<Case> = vec![
            (|r| r.proposer_window_epochs = 65, &["proposerWindowEpochs at most 64 (8.2)"]),
            // 300 + 64 + 1 epochs of 4 minutes, past a day of 360; 300
            // inclusion epochs are within a day.
            (
                |r| (r.vote_inclusion_epochs, r.proposer_window_epochs) = (300, 64),
                &["the proposer window within a day: (voteInclusionEpochs + proposerWindowEpochs + 1) epochs at most a day (8.2)"],
            ),
            (|r| r.vest_rule = 3, &["vestRule 1 or 2 (7.4)"]),
            (|r| (r.vest_rule, r.vest_divisor) = (2, 91), &["vestDivisor from 1 to 90 under vestRule 2 (7.4)"]),
            (
                |r| (r.vest_rule, r.off_roster_work_bps) = (2, 1_350),
                &["the best-effort walk takes more than maxRosterKeys accounts a day under vestRule 2 (7.4)"],
            ),
        ];
        for (i, (break_it, want)) in v3_cases.iter().enumerate() {
            let mut r = v3.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "rule version 3 case {i}");
            // Rule version 1 registers neither key, so their values break
            // no rule of theirs there.
            let mut r = Rules { version: 1, ..r };
            r.vest_divisor = v1.vest_divisor;
            assert_eq!(r.faults(), Vec::<String>::new(), "rule version 3 case {i} under rule version 1");
        }
        // Rule version 4's value rule (3.2, 8.2): from rule version 3's rule
        // set at rule version 4 with its entry's 15,000. At launch values
        // the window's end is 17,000, so 500 and 17,000 are refused, and a
        // narrower window refuses 15,000. Under rule version 3, which
        // doesn't register the key, no value of it is refused.
        let v4 = Rules { version: BACKUP_RULE_VERSION, backup_delay_ms: 15_000, ..v3.clone() };
        assert_eq!(v4.faults(), Vec::<String>::new());
        const BACKUP: &str = "backupDelayMs 0, or above blockSendMs and below the boost window's end (8.2)";
        const TWO: &str = "slotsPerEpoch at least 2 from rule version 4, so an epoch has a slot after its first (8.2)";
        let v4_cases: Vec<Case> = vec![
            (|r| r.backup_delay_ms = 500, &[BACKUP]),
            (|r| r.backup_delay_ms = 17_000, &[BACKUP]),
            (|r| r.backup_delay_ms = u32::MAX, &[BACKUP]),
            (|r| r.proposer_boost_window_bps = 8_000, &[BACKUP]),
            // One slot an epoch, a roster small enough that every other
            // rule holds: an epoch with no slot after its first.
            (|r| (r.slots_per_epoch, r.max_roster_keys) = (1, 1_000), &[TWO]),
            (|r| (r.slots_per_epoch, r.max_roster_keys, r.backup_delay_ms) = (1, 1_000, 0), &[TWO]),
        ];
        for (i, (break_it, want)) in v4_cases.iter().enumerate() {
            let mut r = v4.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "rule version 4 case {i}");
            let r = Rules { version: LIVENESS_RULE_VERSION, ..r };
            assert_eq!(r.faults(), Vec::<String>::new(), "rule version 4 case {i} under rule version 3");
            assert_eq!(r.backup_delay(), 0, "rule version 4 case {i} under rule version 3");
        }
        for ok in [0, 501, 15_000, 16_999] {
            let r = Rules { backup_delay_ms: ok, ..v4.clone() };
            assert_eq!((r.faults(), r.backup_delay()), (Vec::<String>::new(), ok), "backupDelayMs {ok}");
        }
        // Rule version 5's value rules (3.2, 8.10), which only a rule set
        // whose rule version registers rule version 5's keys meets: from rule
        // version 4's rule set at rule version 5 with its entry's values
        // (`schedule::RULE_V5_ENTRY`: tdhAgreeMode 1, tdhApplyFromMs 0, and
        // the rest rule version 1's fields already hold). Under rule version
        // 4, which doesn't register them, no value of them is refused, and
        // the accessors read rule versions 1 to 4's meaning: the equality
        // rule, and no attestation.
        let v5 = Rules { version: TDH_AGREE_RULE_VERSION, tdh_agree_mode: 1, tdh_apply_from_ms: 0, ..v4.clone() };
        assert_eq!(v5.faults(), Vec::<String>::new());
        assert_eq!(
            (v5.tdh_agree_mode(), v5.tdh_pending_days(), v5.tdh_attest_items_max(), v5.tdh_attest_keys_max()),
            (1, 7, 2, 4_096)
        );
        assert_eq!(v5.tdh_floor(), (3, 4));
        const MODE: &str = "tdhAgreeMode 0 or 1 (8.10)";
        const MODE_6529: &str = "tdhAgreeMode 1 under $6529 (3.6, 8.10)";
        const PENDING: &str = "tdhPendingDays from 1 to 7, so the window holds at most 8 days (8.10)";
        const ITEMS: &str =
            "tdhAttestItemsMax from 1 to SYSTEM's maxItems less one, so the apply fits beside them (8.10)";
        const KEYS: &str = "tdhAttestKeysMax from 1 to 4,096 (8.10, 5.4)";
        const FLOOR: &str = "3/4 <= tdhFloorNum / tdhFloorDen <= 1, so the bar is above half of W - F (8.10)";
        let v5_cases: Vec<Case> = vec![
            (|r| r.tdh_agree_mode = 2, &[MODE]),
            (|r| r.tdh_agree_mode = u8::MAX, &[MODE]),
            (|r| (r.currency_asset, r.tdh_agree_mode) = (ids::asset_6529(), 0), &[MODE_6529]),
            (|r| (r.currency_asset, r.tdh_agree_mode) = (ids::asset_6529(), 2), &[MODE, MODE_6529]),
            (|r| r.tdh_pending_days = 0, &[PENDING]),
            (|r| r.tdh_pending_days = 8, &[PENDING]),
            (|r| r.tdh_pending_days = u16::MAX, &[PENDING]),
            (|r| r.tdh_attest_items_max = 0, &[ITEMS]),
            (|r| r.tdh_attest_items_max = 16, &[ITEMS]),
            (|r| r.section_caps[1].max_items = 2, &[ITEMS]),
            (|r| r.tdh_attest_keys_max = 0, &[KEYS]),
            (|r| r.tdh_attest_keys_max = 4_097, &[KEYS]),
            (|r| r.tdh_floor_den = 0, &[FLOOR]),
            (|r| (r.tdh_floor_num, r.tdh_floor_den) = (0, 0), &[FLOOR]),
            (|r| (r.tdh_floor_num, r.tdh_floor_den) = (2, 3), &[FLOOR]),
            (|r| (r.tdh_floor_num, r.tdh_floor_den) = (74, 100), &[FLOOR]),
            (|r| (r.tdh_floor_num, r.tdh_floor_den) = (5, 4), &[FLOOR]),
            (|r| (r.tdh_floor_num, r.tdh_floor_den) = (u16::MAX, u16::MAX - 1), &[FLOOR]),
        ];
        for (i, (break_it, want)) in v5_cases.iter().enumerate() {
            let mut r = v5.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "rule version 5 case {i}");
            let r = Rules { version: BACKUP_RULE_VERSION, ..r };
            assert_eq!(r.faults(), Vec::<String>::new(), "rule version 5 case {i} under rule version 4");
            let read = (r.tdh_agree_mode(), r.tdh_pending_days(), r.tdh_attest_items_max(), r.tdh_attest_keys_max());
            assert_eq!(read, (0, 0, 0, 0), "rule version 5 case {i} under rule version 4");
        }
        for (mode, days, items, keys, floor) in [
            (0, 1, 1, 1, (3, 4)),
            (1, 7, 15, 4_096, (1, 1)),
            (1, 3, 2, 4_096, (75, 100)),
            (0, 7, 2, 1_000, (u16::MAX, u16::MAX)),
            (1, 7, 2, 4_096, (3 * 16_383, 4 * 16_383)),
        ] {
            let r = Rules {
                tdh_agree_mode: mode,
                tdh_pending_days: days,
                tdh_attest_items_max: items,
                tdh_attest_keys_max: keys,
                tdh_floor_num: floor.0,
                tdh_floor_den: floor.1,
                ..v5.clone()
            };
            assert_eq!(r.faults(), Vec::<String>::new(), "{mode} {days} {items} {keys} {floor:?}");
            assert_eq!((r.tdh_agree_mode(), r.tdh_floor()), (mode, floor));
        }
        // Rule version 6's [6] keys (1.14), on its rule set as a test sees it
        // before the table holds row 6 (`Rules::row6_preview`); rule version
        // 1 registers neither.
        let v6 = Rules::row6_preview([7; 32]);
        assert_eq!(v6.faults(), Vec::<String>::new());
        let v6_cases: Vec<Case> = vec![
            (|r| r.rejoin_wait_ms = DAY_MS - 1, &["rejoinWaitMs from a day to 365 days (1.14)"]),
            (|r| r.import_records_per_block = 127, &["importRecordsPerBlock from 128 to 16,384 (1.14)"]),
            // The [L] keys rule version 6 is the first to run.
            (|r| r.max_vote_abs = 0, &["maxVoteAbs from 1 to 2^59 (1.14)"]),
            (|r| r.max_vote_abs = (1 << 59) + 1, &["maxVoteAbs from 1 to 2^59 (1.14)"]),
            (|r| r.max_session_keys = 0, &["maxSessionKeys positive (1.14)"]),
            (|r| r.max_grants = 0, &["maxGrants positive (1.14)"]),
            (|r| r.max_ratings_per_rater = 0, &["maxRatingsPerRater positive (1.14)"]),
            (|r| r.max_session_lifetime_ms = DAY_MS - 1, &["maxSessionLifetimeMs from a day to 365 days (1.14)"]),
            (|r| r.handle_cooldown_ms = MAX_DELAY_MS + 1, &["handleCooldownMs from a day to 365 days (1.14)"]),
            (|r| r.award_walk_days_max = 0, &["awardWalkDaysMax from 1 to 31 (7.5)"]),
        ];
        for (i, (break_it, want)) in v6_cases.iter().enumerate() {
            let mut r = v6.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "rule version 6 case {i}");
            let mut r = v1.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "rule version 6 case {i} under rule version 1");
        }
        // Rule version 7's [7] keys (1.15, 1.16), on its rule set as a test
        // sees it before the table holds row 7 (`Rules::row7_preview`); rule
        // versions 1 and 6 register none of them.
        let v7 = Rules::row7_preview([7; 32]);
        assert_eq!(v7.faults(), Vec::<String>::new());
        let v7_cases: Vec<Case> = vec![
            (|r| r.max_decisions_per_wave = 0, &["maxDecisionsPerWave from 1 to 1,024 (1.16)"]),
            (|r| r.max_entries_per_author = 0, &["maxEntriesPerAuthor positive (1.16)"]),
            (
                |r| r.min_gap_ms = HOUR_MS - 1,
                &["minGapMs at least an hour and at most maxGapMs, which is at most 2^53 - 1 (1.16)"],
            ),
            (
                |r| r.max_gap_ms = MAX_GAP_MS + 1,
                &["minGapMs at least an hour and at most maxGapMs, which is at most 2^53 - 1 (1.16)"],
            ),
            (
                |r| r.max_time_lock_ms = MAX_TIME_LOCK_MS + 1,
                &["maxTimeLockMs at most 30 days; floor(30 days / slotMs) + 3 below 2^17, so slotMs at least 19,776 (1.16)"],
            ),
            (|r| r.max_live_pauses = 65, &["maxLivePauses from 1 to 64 (1.16)"]),
            (|r| r.max_active_entries = 1_025, &["maxActiveEntries from 1 to 1,024 (1.16)"]),
            (|r| r.max_votes_per_voter = 0, &["maxVotesPerVoter from 1 to 256 (1.16)"]),
            (
                |r| r.max_tx_work = ROW7_MIN_MAX_TX_WORK - 1,
                &["maxTxWork at least 5,870,000 and 5,790,164 + 1,509 x stateRuPerByte with the [7] keys, so 5.4's worst transactions fit"],
            ),
            // The floor at stateRuPerByte 53 is 5,870,141 (5,790,164 + 1,509
            // x 53); at 52, 5,868,632, below 5,870,000.
            (|r| (r.state_ru_per_byte, r.max_tx_work) = (52, ROW7_MIN_MAX_TX_WORK), &[]),
            (|r| (r.state_ru_per_byte, r.max_tx_work) = (53, ROW7_MIN_MAX_TX_WORK), &["maxTxWork at least 5,870,000 and 5,790,164 + 1,509 x stateRuPerByte with the [7] keys, so 5.4's worst transactions fit"]),
            (|r| (r.state_ru_per_byte, r.max_tx_work) = (53, 5_870_141), &[]),
            // [6] alone takes maxVoteAbs up to 2^59; [7] below 2^54.
            (|r| r.max_vote_abs = (1 << 54) - 1, &[]),
            (|r| r.max_vote_abs = 1 << 54, &["maxVoteAbs below 2^54 with the [7] keys, so a voter's spent in a decision fits uint64 (1.16)"]),
            // A waves file hash needs an identities file hash beside it.
            (|r| (r.waves_import_file_hash, r.import_file_hash) = ([7; 32], [8; 32]), &[]),
            (
                |r| (r.waves_import_file_hash, r.import_file_hash) = ([7; 32], [0; 32]),
                &["wavesImportFileHash non-zero only beside a non-zero importFileHash, which the waves file names (4.7 rule 2)"],
            ),
        ];
        for (i, (break_it, want)) in v7_cases.iter().enumerate() {
            let mut r = v7.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "rule version 7 case {i}");
            let mut r = Rules::row6_preview([7; 32]);
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "rule version 7 case {i} under rule version 6");
        }
        // The pTDH row's keys (P65 11), on its rule set over row 7's. Row 7
        // registers none of them, so each case passes there: it holds
        // maxVotesPerVoter and maxTxWork to its own bounds alone.
        let v8 = Rules::ptdh_preview([7; 32]);
        assert_eq!(v8.faults(), Vec::<String>::new());
        assert_eq!((v8.max_votes_per_voter, v8.max_grantees_per_tx, v8.import_records_per_block), (248, 20, 6_400));
        // 3.2's commit rule counts the grant scan's and the settle's parts,
        // each by its step's own rule (P61 1.38), so the waves row's 7,600
        // no longer fits beside them.
        let parts = v8.system_commit_records().1;
        assert_eq!((parts.ptdh, parts.rating_scan), (567 + 566, 400));
        assert!(!Rules { import_records_per_block: 7_600, ..v8.clone() }.commit_rule_holds());
        let v8_cases: Vec<Case> = vec![
            (|r| r.max_grantees_per_tx = 0, &["maxGranteesPerTx from 1 to 128 (P65 11)"]),
            (|r| r.max_grants_per_grantor = 65_537, &["maxGrantsPerGrantor from 1 to 65,536 (P65 11)"]),
            (|r| r.max_scope_items = 9, &["maxScopeItems from 1 to 8 (P65 11)"]),
            (|r| r.max_narrow_scopes = 0, &["maxNarrowScopes from 1 to 64 (P65 11)"]),
            (|r| r.max_revokes_per_tx = 17, &["maxRevokesPerTx from 1 to 16 (P65 11)"]),
            (|r| r.min_grant_amount = 0, &["minGrantAmount at least 1 (P65 11)"]),
            (|r| r.grant_scan_wait_ms = DAY_MS + 1, &["grantScanWaitMs from 0 to 86,400,000 (P65 11)"]),
            (
                |r| r.max_votes_per_voter = 249,
                &["maxVotesPerVoter from 1 to 248 with the pTDH row and the [7] keys (P65 11)"],
            ),
        ];
        for (i, (break_it, want)) in v8_cases.iter().enumerate() {
            let mut r = v8.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "pTDH row case {i}");
            let mut r = v7.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "pTDH row case {i} under rule version 7");
        }
        // The identity control row (the control rule): memberChangeDelayMs
        // from a day to 365 days where the rule set runs it; nowhere before.
        let ctl = Rules::control_preview([7; 32], 0);
        let ctl_cases: Vec<Case> = vec![
            (
                |r| r.member_change_delay_ms = DAY_MS - 1,
                &["memberChangeDelayMs from a day to 365 days (the control rule)"],
            ),
            (
                |r| r.member_change_delay_ms = MAX_DELAY_MS + 1,
                &["memberChangeDelayMs from a day to 365 days (the control rule)"],
            ),
        ];
        // The case the template check reads for the control floor.
        let ctl_work_cases: Vec<Case> = vec![(
            |r| {
                r.state_ru_per_byte = 800;
                r.max_tx_work = 7_000_000;
            },
            &["maxTxWork at least the worst control change's bound, a first policy of 16 members signed by 16 wallets, at stateRuPerByte (the control rule)"],
        )];
        for (break_it, want) in &ctl_work_cases {
            let mut r = ctl.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "the control floor's case");
        }
        for (i, (break_it, want)) in ctl_cases.iter().enumerate() {
            let mut r = ctl.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "control row case {i}");
            let mut r = v8.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "control row case {i} under the pTDH row");
        }
        // The payment wait cap (rule version 12, `delay_cap`): where the rule
        // set registers maxProposalMs under the cap, maxProposalMs at least
        // the cap's wait and a week. No rule set registers that key under
        // the cap until the table composes the proposals row with the cap's
        // row, so the case runs on each such rule set of the table (none
        // yet); before the cap, and under it without the key, no such fault.
        let cap_cases: Vec<Case> = vec![(
            |r| r.max_proposal_ms = crate::delay_cap::MIN_MAX_PROPOSAL_MS - 1,
            &["maxProposalMs at least maxProposalDelayHours and a week (the payment wait cap)"],
        )];
        let mut row = Rules::v1([7; 32]);
        for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
            row.version = v;
            row.define(crate::versions::definition(v).unwrap());
            if let Some(p) = crate::versions::entry_params(v) {
                row.apply_params(&p).unwrap();
            }
            let registers = row.keys_in_force().binary_search(&0x0616).is_ok();
            for (break_it, want) in &cap_cases {
                let mut r = row.clone();
                break_it(&mut r);
                let got = r.faults().iter().any(|f| f == want[0]);
                assert_eq!(got, row.delay_cap() && registers, "the cap's bound at rule version {v}");
            }
        }
        for (break_it, want) in &cap_cases {
            for (name, before) in [("before the cap", ctl.clone()), ("without the key", ctl.clone().with_delay_cap())] {
                let mut r = before;
                break_it(&mut r);
                assert!(!r.faults().iter().any(|f| f == want[0]), "{name}");
            }
        }
        for ms in [DAY_MS, MAX_DELAY_MS] {
            assert_eq!(Rules { member_change_delay_ms: ms, ..ctl.clone() }.faults(), Vec::<String>::new());
        }
        // maxTxWork against the worst control change: 5,690,412 + 4,356 x
        // stateRuPerByte, which passes row 7's floor above 41 RU a byte and
        // holds stateRuPerByte to 71 at maxTxWork 6,000,000.
        assert_eq!(ctl.control_min_max_tx_work(), 5_690_412 + 4_356 * 50);
        let at = |s: u32| Rules { state_ru_per_byte: s, ..ctl.clone() };
        assert!(at(41).control_min_max_tx_work() < at(41).row7_min_max_tx_work());
        assert!(at(42).control_min_max_tx_work() > at(42).row7_min_max_tx_work());
        assert!(at(71).control_min_max_tx_work() <= 6_000_000 && at(72).control_min_max_tx_work() > 6_000_000);
        let heavy = |r: &mut Rules| r.state_ru_per_byte = 800;
        let mut r = ctl.clone();
        heavy(&mut r);
        r.max_tx_work = r.control_min_max_tx_work().max(r.row7_min_max_tx_work());
        assert_eq!(r.faults(), Vec::<String>::new(), "both floors met");
        r.max_tx_work = r.control_min_max_tx_work() - 1;
        assert!(r.max_tx_work >= r.row7_min_max_tx_work(), "row 7's floor is lower here");
        assert_eq!(
            r.faults(),
            ["maxTxWork at least the worst control change's bound, a first policy of 16 members signed by 16 wallets, at stateRuPerByte (the control rule)"]
        );
        let mut before = v8.clone();
        heavy(&mut before);
        before.max_tx_work = r.max_tx_work;
        assert!(!before.faults().iter().any(|f| f.contains("control change")), "no fault without the rule");
        // The created assets' key (catalogue F.7) on the pTDH row with
        // their open function over it; the pTDH row has none, so the case
        // passes there. Its edge, 21e27, holds.
        let assets = Rules::assets_preview([7; 32]);
        assert_eq!(assets.faults(), Vec::<String>::new());
        let asset_cases: Vec<Case> = vec![(|r| r.asset_create_fee = SUPPLY_CAP + 1, &["assetCreateFee at most 21e27"])];
        for (i, (break_it, want)) in asset_cases.iter().enumerate() {
            let mut r = assets.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "created assets case {i}");
            let mut r = v8.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "created assets case {i} without created assets");
        }
        assert_eq!(Rules { asset_create_fee: SUPPLY_CAP, ..assets.clone() }.faults(), Vec::<String>::new());
        // The pools' keys ([19], P61 "Pools", vector poolsFeeRange) on their
        // preview, in their order; the created assets' rule set holds
        // neither key, so each case passes there. Each bound's edge holds.
        let pools = Rules::pools_preview([7; 32]);
        assert_eq!(pools.faults(), Vec::<String>::new());
        let pool_cases: Vec<Case> = vec![
            (|r| r.pool_create_fee = SUPPLY_CAP + 1, &["poolCreateFee at most 21e27"]),
            (|r| r.min_liquidity = 0, &["minLiquidity from 1 to 1,000,000"]),
            (|r| r.min_liquidity = 1_000_001, &["minLiquidity from 1 to 1,000,000"]),
            (
                |r| {
                    r.pool_create_fee = u128::MAX;
                    r.min_liquidity = 0;
                },
                &["poolCreateFee at most 21e27", "minLiquidity from 1 to 1,000,000"],
            ),
        ];
        for (i, (break_it, want)) in pool_cases.iter().enumerate() {
            let mut r = pools.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "pools case {i}");
            let mut r = assets.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "pools case {i} without the pools' keys");
        }
        for ok in [
            Rules { pool_create_fee: SUPPLY_CAP, ..pools.clone() },
            Rules { min_liquidity: 1, ..pools.clone() },
            Rules { min_liquidity: 1_000_000, ..pools.clone() },
        ] {
            assert_eq!(ok.faults(), Vec::<String>::new());
        }
        // The 6529 NFT's keys (catalogue F.7, NF1.9) on the pTDH row with its
        // open functions over it; the pTDH row runs no NFT, so each case
        // passes there. Each bound's edge holds.
        let nft = Rules::nft_held_preview([7; 32]);
        assert_eq!(nft.faults(), Vec::<String>::new());
        let nft_cases: Vec<Case> = vec![
            (|r| r.max_mint_recipients = 17, &["maxMintRecipients from 1 to 16 (catalogue F.7)"]),
            (|r| r.max_royalty_bps = 10_001, &["maxRoyaltyBps from 0 to 10,000 (catalogue F.7)"]),
            (|r| r.collection_create_fee = SUPPLY_CAP + 1, &["collectionCreateFee from 0 to 21e27 (catalogue F.7)"]),
            (|r| r.max_work_creators = 0, &["maxWorkCreators from 1 to 64 (catalogue NF1.9)"]),
            (|r| r.max_work_classes = 0, &["maxWorkClasses from 1 to 255 (catalogue NF1.9)"]),
            (|r| r.max_split_recipients = 33, &["maxSplitRecipients from 1 to 32 (catalogue NF1.9)"]),
            (|r| r.max_mint_units = 0, &["maxMintUnits from 1 to 16 (catalogue NF1.9)"]),
            (|r| r.draft_life_ms = DAY_MS - 1, &["draftLifeMs from 1 to 365 days (catalogue NF1.9)"]),
            (|r| r.work_create_fee = SUPPLY_CAP + 1, &["workCreateFee from 0 to 21e27 (catalogue NF1.9)"]),
            (|r| r.max_window_ms = 3_599_999, &["maxWindowMs from 1 hour to 3,650 days (catalogue NF1.9)"]),
            (
                |r| (r.max_work_creators, r.max_split_recipients) = (64, 32),
                &["555 + 32 x maxWorkCreators + 70 x maxSplitRecipients at most maxTxBytes (catalogue NF1.9)"],
            ),
        ];
        for (i, (break_it, want)) in nft_cases.iter().enumerate() {
            let mut r = nft.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "6529 NFT case {i}");
            let mut r = v8.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "6529 NFT case {i} without the NFT");
        }
        let edges: [fn(&mut Rules); 7] = [
            |r| (r.max_mint_recipients, r.max_mint_units, r.max_work_classes) = (1, 1, 255),
            |r| (r.max_royalty_bps, r.collection_create_fee, r.work_create_fee) = (10_000, SUPPLY_CAP, SUPPLY_CAP),
            |r| (r.max_work_creators, r.max_split_recipients) = (1, 1),
            |r| (r.max_work_creators, r.max_split_recipients) = (40, 32),
            |r| (r.max_work_creators, r.max_split_recipients) = (64, 21),
            |r| (r.draft_life_ms, r.max_window_ms) = (DAY_MS, 3_600_000),
            |r| (r.draft_life_ms, r.max_window_ms) = (365 * DAY_MS, 3_650 * DAY_MS),
        ];
        for edge in edges {
            let mut r = nft.clone();
            edge(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new());
        }
        // The held sends' keys (catalogue NF1.9), where the rule set holds
        // NFT sends; and the NFT never without them.
        let held = Rules::nft_held_preview([7; 32]);
        assert_eq!(held.faults(), Vec::<String>::new());
        let held_cases: Vec<Case> = vec![
            (
                |r| r.ops.retain(|o| o.0 != code::RECEIPT_ACCEPT),
                &["the 6529 NFT opens with its held sends (P61 6529 NFT basics)"],
            ),
            (|r| r.max_receipts_per_recipient = 0, &["maxReceiptsPerRecipient from 1 to 65,535 (catalogue NF1.9)"]),
            (|r| r.max_receipts_per_sender = 65_536, &["maxReceiptsPerSender from 1 to 65,535 (catalogue NF1.9)"]),
            (|r| r.receipt_expiry_ms = 3_599_999, &["receiptExpiryMs from 1 hour to 365 days (catalogue NF1.9)"]),
            (
                |r| r.receipt_expiry_ms = 365 * DAY_MS + 1,
                &["receiptExpiryMs from 1 hour to 365 days (catalogue NF1.9)"],
            ),
        ];
        for (i, (break_it, want)) in held_cases.iter().enumerate() {
            let mut r = held.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "held sends case {i}");
            let mut r = v8.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "held sends case {i} without the NFT");
        }
        for edge in [
            |r: &mut Rules| {
                (r.max_receipts_per_recipient, r.max_receipts_per_sender, r.receipt_expiry_ms) = (1, 1, 3_600_000)
            },
            |r: &mut Rules| {
                (r.max_receipts_per_recipient, r.max_receipts_per_sender, r.receipt_expiry_ms) =
                    (65_535, 65_535, 365 * DAY_MS)
            },
        ] {
            let mut r = held.clone();
            edge(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new());
        }
        // The market's keys (catalogue F.7) on the NFT's rule set with its
        // open function over it; the NFT's runs no market, so each case
        // passes there. Each bound's edge holds.
        let market = Rules::market_preview([7; 32]);
        assert_eq!(market.faults(), Vec::<String>::new());
        let market_cases: Vec<Case> = vec![
            (|r| r.max_open_orders_per_maker = 0, &["maxOpenOrdersPerMaker from 1 to 65,535 (catalogue F.7)"]),
            (|r| r.max_order_ms = 365 * DAY_MS + 1, &["maxOrderMs from 1 to 31,536,000,000 (catalogue F.7)"]),
        ];
        // Below the range's other end, the same fault.
        let none = Rules { max_order_ms: 0, ..market.clone() };
        assert_eq!(none.faults(), vec!["maxOrderMs from 1 to 31,536,000,000 (catalogue F.7)".to_string()]);
        for (i, (break_it, want)) in market_cases.iter().enumerate() {
            let mut r = market.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "market case {i}");
            let mut r = nft.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "market case {i} without the market");
        }
        for edge in [
            |r: &mut Rules| (r.max_open_orders_per_maker, r.max_order_ms) = (1, 1),
            |r: &mut Rules| (r.max_open_orders_per_maker, r.max_order_ms) = (u16::MAX, 365 * DAY_MS),
        ] {
            let mut r = market.clone();
            edge(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new());
        }
        // 6529 AI's paid channels (3.2 [15]) on their preview, each rule
        // alone; the market's rule set holds no channel key, so none there.
        let channels = Rules::ai_channels_preview([1; 32]);
        let mut panel = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for index in 1..=crate::versions::FIRST_CHAIN.len() as u32 {
            panel.version = index;
            panel.define(crate::versions::definition(index).unwrap());
            if let Some(values) = crate::versions::entry_params(index) {
                panel.apply_params(&values).unwrap();
            }
        }
        panel.eth_start = crate::schedule::TEST_ETH_START;
        assert!(panel.faults().is_empty());
        let panel_cases: Vec<Case> = vec![(|r| r.audit_ref_max = 2, &["auditRefMax 0 or 1"])];
        for (change, expected) in &panel_cases {
            let mut r = panel.clone();
            change(&mut r);
            assert_eq!(r.faults(), *expected);
        }
        let channels_cases: Vec<Case> = vec![
            (|r| r.ch_min_deposit = r.ch_max_deposit + 1, &["CH_MIN_DEPOSIT at most CH_MAX_DEPOSIT"]),
            (|r| (r.ch_min_deposit, r.ch_max_deposit) = (0, 0), &["CH_MAX_DEPOSIT from 1 base unit to 21e27"]),
            (|r| r.ch_min_lifetime = r.ch_max_lifetime + 1, &["CH_MIN_LIFETIME at most CH_MAX_LIFETIME"]),
            (|r| r.ch_grace = 0, &["CH_GRACE above 0"]),
            (|r| r.ch_max_lifetime = 365 * DAY_MS - r.ch_grace + 1, &["CH_MAX_LIFETIME + CH_GRACE at most 365 days"]),
        ];
        for (i, (break_it, want)) in channels_cases.iter().enumerate() {
            let mut r = channels.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "channels case {i}");
            let mut r = market.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "channels case {i} without the channels");
        }
        // maxTxWork: the pTDH row shares row 7's floor (P61 3.2, P65 11), so
        // just below it both rules fault on the pTDH row's rule set, and row
        // 7's alone on rule version 7's.
        assert_eq!(ROW7_MIN_MAX_TX_WORK, PTDH_MIN_MAX_TX_WORK);
        let v8_floor_cases: Vec<Case> = vec![(
            |r| r.max_tx_work = PTDH_MIN_MAX_TX_WORK - 1,
            &[
                "maxTxWork at least 5,870,000 and 5,790,164 + 1,509 x stateRuPerByte with the [7] keys, so 5.4's worst transactions fit",
                "maxTxWork at least 5,870,000 with the pTDH row and the [7] keys, so the worst VOTE_SET fits (P65 11)",
            ],
        )];
        for (break_it, want) in &v8_floor_cases {
            let mut r = v8.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "the shared floor on the pTDH row");
            let mut r = v7.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), [want[0]], "the shared floor on rule version 7");
        }
        // The proposals row's floor (1.12 under W1): its worst
        // PROPOSAL_APPROVE, 5,896,228 at stateRuPerByte 50.
        let v10 = Rules::proposals_preview([7; 32]);
        assert_eq!(v10.faults(), Vec::<String>::new());
        let v10_cases: Vec<Case> = vec![(
            |r| r.max_tx_work = 5_896_227,
            &["maxTxWork at least 4,968,728 + 19,156 x stateRuPerByte, so the worst PROPOSAL_APPROVE fits (3.2, 1.36)"],
        )];
        for (break_it, want) in &v10_cases {
            let mut r = v10.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "the proposals row's floor");
        }
        // From rule version 18, where the rule set runs the approvals
        // (`Rules::eth_approvals`), the same floor counts each entry's mark
        // (the one way to sign), in its own words: 4,968,728 + 23,026 x
        // stateRuPerByte, 6,120,028 at 50 and 6,143,054 at 51. The row that
        // opens the approvals raises maxTxWork from the chain's 6,000,000 to
        // 6,150,000 (`approvals::MAX_TX_WORK_ENTRY`). Over rule version
        // 18's rule set as the champion keys' tests compose it (the
        // champions' preview, whose registry is the table's last row's at
        // any rule version, co-signing opened at 17 and key creation at
        // 18), which has no marks, and the same with the approvals' flag: at
        // 6,150,000 at stateRuPerByte 50 or 51, and at 51 with maxTxWork at
        // the floor itself, the one fault is co-signing's one-gate fault,
        // which that rule set has already: `cosign::opened` sets
        // walletCosignFromRuleVersion's value, and no row of the table
        // registers the key. One below the floor, the floor's fault comes
        // first (`later_key_faults` runs before `cosign::key_faults`). The
        // case lists the floor's fault alone, as the fault table at the end
        // reads rules.rs's own faults, and its loop puts co-signing's after
        // it.
        let preview = Rules::champions_preview([7; 32]);
        assert_eq!(preview.faults(), Vec::<String>::new());
        assert_eq!((preview.max_tx_work, preview.state_ru_per_byte), (6_000_000, 50));
        let rv17 = crate::cosign::opened(Rules { version: crate::cosign::FROM_RULE_VERSION, ..preview }, 17);
        let rv18 = crate::champion_keys::opened(Rules { version: crate::champion_keys::RULE_VERSION, ..rv17 });
        assert!(rv18.wallet_cosign_open() && rv18.champion_keys() && !rv18.eth_approvals());
        let gate = [crate::cosign::ONE_GATE_FAULT];
        assert_eq!(rv18.faults(), gate);
        assert_eq!(crate::approvals::MAX_TX_WORK_ENTRY, 6_150_000);
        let marked = Rules {
            version: crate::approvals::RULE_VERSION,
            eth_approvals: true,
            max_tx_work: crate::approvals::MAX_TX_WORK_ENTRY,
            ..rv18
        };
        let marked_51 = Rules { state_ru_per_byte: 51, ..marked.clone() };
        assert!(marked.eth_approvals());
        assert_eq!((marked.proposals_min_max_tx_work(), marked_51.proposals_min_max_tx_work()), (6_120_028, 6_143_054));
        let at_floor = Rules { max_tx_work: 6_143_054, ..marked_51.clone() };
        for r in [&marked, &marked_51, &at_floor] {
            assert_eq!(r.faults(), gate, "{} at {}", r.max_tx_work, r.state_ru_per_byte);
        }
        let marks_cases: Vec<Case> = vec![(
            |r| r.max_tx_work = 6_143_053,
            &["maxTxWork at least 4,968,728 + 23,026 x stateRuPerByte, so the worst PROPOSAL_APPROVE fits with its approvers' marks (3.2, 1.36)"],
        )];
        for (break_it, want) in &marks_cases {
            let mut r = marked_51.clone();
            break_it(&mut r);
            let want: Vec<&str> = want.iter().copied().chain(gate).collect();
            assert_eq!(r.faults(), want, "one below the floor with the marks and stateRuPerByte 51");
        }
        // Rule version 19: the control rule's floor counts the co-signers'
        // Receivables and a delegate's entry for each of 16 signers, in its
        // own words (`work::control_worst_delegates`). At stateRuPerByte 48
        // it is above every other floor, so one below it gives its fault
        // alone, and the floor of rule versions 11 to 18 gives none.
        let dl = crate::wallet_delegates::opened(
            Rules { version: crate::wallet_delegates::RULE_VERSION, ..marked.clone() },
            crate::approvals::APPROVALS_CONTRACT,
        );
        let dl_48 = Rules { state_ru_per_byte: 48, ..dl.clone() };
        assert!(dl.wallet_delegates());
        assert_eq!(
            dl.control_min_max_tx_work() - crate::work::control_worst_bound(dl.prices(), 50),
            16 * 7_400 + 15 * 90 * 50
        );
        let dl_cases: Vec<Case> = vec![(
            |r| r.max_tx_work = r.control_min_max_tx_work() - 1,
            &["maxTxWork at least 5,808,812 + 5,706 x stateRuPerByte, the worst control change (rule version 19)"],
        )];
        for (break_it, want) in &dl_cases {
            let before = dl_48.faults();
            let at_floor = Rules { max_tx_work: dl_48.control_min_max_tx_work(), ..dl_48.clone() };
            assert_eq!(at_floor.faults(), before, "at the floor");
            let mut r = dl_48.clone();
            break_it(&mut r);
            assert!(r.max_tx_work >= r.proposals_min_max_tx_work().max(r.row11_min_max_tx_work()), "the others met");
            assert!(r.max_tx_work >= crate::cosign::floor(48), "co-signing's met");
            let mut got = r.faults();
            let at = got.iter().position(|f| f == want[0]).expect("the floor's fault");
            got.remove(at);
            assert_eq!(got, before, "one below the floor at stateRuPerByte 48 gives its fault alone");
        }
        // Each bound's edge holds; a wait of 0 is no wait.
        let edges: [fn(&mut Rules); 9] = [
            |r| r.max_grantees_per_tx = 128,
            |r| r.max_grants_per_grantor = 65_536,
            |r| r.max_scope_items = 8,
            |r| r.max_narrow_scopes = 64,
            |r| r.max_revokes_per_tx = 16,
            |r| r.grant_scan_wait_ms = 0,
            |r| r.grant_scan_wait_ms = DAY_MS,
            |r| r.max_votes_per_voter = 248,
            |r| r.max_tx_work = PTDH_MIN_MAX_TX_WORK,
        ];
        for (i, edge) in edges.iter().enumerate() {
            let mut r = v8.clone();
            edge(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "pTDH row edge {i}");
        }
        // Rule version 8's handle limits (P61), over row 7 as its vectors run
        // them; rule version 7 registers neither key. A year holds, and a
        // wait or season of 0 is none.
        let handles = Rules::handles_preview([7; 32]);
        assert_eq!(handles.faults(), Vec::<String>::new());
        let handle_cases: Vec<Case> = vec![
            (|r| r.handle_claim_wait_ms = MAX_DELAY_MS + 1, &["handleClaimWaitMs at most 365 days (handle claims)"]),
            (|r| r.handle_season_days = 366, &["handleSeasonDays at most 365 (handle claims)"]),
            (|r| r.handle_season_days = u16::MAX, &["handleSeasonDays at most 365 (handle claims)"]),
        ];
        for (i, (break_it, want)) in handle_cases.iter().enumerate() {
            let mut r = handles.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "handle limits case {i}");
            let mut r = v7.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "handle limits case {i} under rule version 7");
        }
        // The AI row's anchor (1.17 as 6529 AI's page revises
        // it): while SERVING_GRANT runs, no entry deletes a RANDAO mix
        // sooner than 7 days after its epoch began; rule version 7's rule
        // set, which doesn't run it, isn't held to that.
        let ai = Rules::ai_preview([7; 32]);
        assert_eq!(ai.faults(), Vec::<String>::new());
        let ai_cases: Vec<Case> = vec![(
            |r| r.randao_keep_ms = crate::ai_ops::MAX_GRANT_POST_MS - 1,
            &["randaoKeepMs at least maxGrantPostMs while module 0x10 runs (1.17)"],
        )];
        for (i, (break_it, want)) in ai_cases.iter().enumerate() {
            let mut r = ai.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "AI row case {i}");
            let mut r = v7.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "AI row case {i} under rule version 7");
        }
        let handle_edges: [fn(&mut Rules); 4] = [
            |r| r.handle_claim_wait_ms = MAX_DELAY_MS,
            |r| r.handle_claim_wait_ms = 0,
            |r| r.handle_season_days = 365,
            |r| r.handle_season_days = 0,
        ];
        for (i, edge) in handle_edges.iter().enumerate() {
            let mut r = handles.clone();
            edge(&mut r);
            assert_eq!(r.faults(), Vec::<String>::new(), "handle limits edge {i}");
        }
        // Rule version 12's fence cursor, on the seat preview:
        // the other records raised until the headroom is one under the
        // floor. The pinned W is then past the headroom too, so the commit
        // rule's fault comes with the floor's; its own case is above.
        let seat_cases: Vec<Case> = vec![(
            |r| {
                let (total, parts) = r.system_commit_records();
                let limit =
                    u64::from(r.vote_deadline_ms) * 1_000_000 * u64::from(COMMIT_SHARE_BPS) / (COMMIT_NS_MAX * 10_000);
                let room = limit - 1 - (total - parts.fence_cursor);
                let floor = u64::from(crate::validator_seat::FENCE_WRITES_FLOOR);
                r.import_records_per_block += u32::try_from(room + 1 - floor).unwrap();
            },
            &["rule version 12's fence cursor holds at least 118 writes a block within the commit rule (3.2)"],
        )];
        let commit_fault = "a block's system commit at most 2% of the vote deadline (3.2, 8.3)";
        for (i, (break_it, want)) in seat_cases.iter().enumerate() {
            let mut r = Rules::seat_preview([7; 32], 5);
            break_it(&mut r);
            let faults = r.faults();
            assert!(faults.iter().any(|f| f == commit_fault), "seat case {i}: the pin past the headroom");
            for w in want.iter() {
                assert_eq!(faults.iter().filter(|f| f == w).count(), 1, "seat case {i}: {w}");
            }
            let mut r = Rules::control_preview([7; 32], 5);
            break_it(&mut r);
            assert!(!r.faults().iter().any(|f| want.contains(&f.as_str())), "seat case {i} without the seat");
        }
        // The model list's rule set (6529 AI's part A) has no fault, and
        // no rule reads part A's AUDIT_REF_MAX, which it doesn't register.
        let models = Rules::ai_models_preview([7; 32]);
        assert_eq!(models.faults(), Vec::<String>::new());
        assert_eq!(Rules { audit_ref_max: u8::MAX, ..models.clone() }.faults(), Vec::<String>::new());
        // At 30-second slots 30 days is 86,400 slots, below 2^17 - 3. The
        // window is tested at 30 days whatever maxTimeLockMs is: 19,776 ms
        // is the shortest slot (131,067 + 3 below 2^17), and at 19,775 or
        // 15,000 even a lock of a second fails.
        assert!(time_lock_fits(MAX_TIME_LOCK_MS, 30_000) && !time_lock_fits(MAX_TIME_LOCK_MS + 1, 30_000));
        assert!(time_lock_fits(MAX_TIME_LOCK_MS, 19_776) && !time_lock_fits(MAX_TIME_LOCK_MS, 19_775));
        assert!(!time_lock_fits(1_000, 19_775) && !time_lock_fits(1_000, 15_000) && time_lock_fits(0, 19_776));
        assert!(!time_lock_fits(0, 0));
        // maxTxWork's [7] floor sits above 3.2's floor for every rule set.
        let mut r = v7.clone();
        r.max_tx_work = MIN_MAX_TX_WORK;
        assert_eq!(r.faults().len(), 1, "5,800,000 is below the [7] floor");
        r.max_tx_work = ROW7_MIN_MAX_TX_WORK;
        assert_eq!(r.faults(), Vec::<String>::new());
        for (i, (break_it, want)) in v1_cases.iter().enumerate() {
            let mut r = v1.clone();
            break_it(&mut r);
            assert_eq!(r.faults(), *want, "rule version 1 case {i}");
            assert_eq!(r.faults_test_only(), Vec::<String>::new(), "rule version 1 case {i}, a vector's clock");
            let mut r = l.clone();
            break_it(&mut r);
            assert_eq!(r.faults_test_only(), Vec::<String>::new(), "rule version 1 case {i} under rule set L");
        }
        // $6529 is a currency a rule set may hold; entry 0's is $fake6529
        // and only the switch moves it (3.4 rule 6, the schedule's).
        let switched = Rules { version: SWITCH_RULE_VERSION, currency_asset: ids::asset_6529(), ..v1.clone() };
        assert_eq!(switched.faults(), Vec::<String>::new());
        // The first chain's switch registers rule version 5's keys, so it
        // holds tdhAgreeMode 1 (`v5_cases`).
        // The first chain's switch registers row 6's keys too (P61 1.14):
        // awardWalkDaysMax at row 6's entry, 7.
        let mut first_switch = Rules {
            version: FIRST_CHAIN_SWITCH_RULE_VERSION,
            currency_asset: ids::asset_6529(),
            tdh_agree_mode: 1,
            award_walk_days_max: 7,
            // The pTDH row's entry, before the switch, sets them (P65 11):
            // importRecordsPerBlock leaves room for the grant scan and the
            // settle in 3.2's commit rule.
            max_votes_per_voter: PTDH_MAX_VOTES_PER_VOTER,
            import_records_per_block: 6_400,
            // Row 11's entry sets heldFromRuleVersion to its own rule
            // version, 11 (P61 1.35).
            held_from_rule_version: 11,
            // The Ethereum input's entry, once a row registers it, carries an
            // ethStart: the release tooling's (a zero one fails its rule 2).
            eth_start: crate::schedule::TEST_ETH_START,
            // Row 15's entry sets proposalFormsFromRuleVersion to its own
            // rule version, 15 (3.3, `proposal_actions::entry_params`).
            proposal_forms_from_rule_version: 15,
            // The switch registers row 17's walletCosignFromRuleVersion, so
            // it holds 3.2's [17]: row 17's define opens co-signing and its
            // entry sets the key to its own rule version, 17
            // (`cosign::open`, `cosign::entry_params_at`).
            wallet_cosign: true,
            wallet_cosign_from_rule_version: 17,
            ..v1.clone()
        };
        // The switch keeps row 18's definition and its parameter values.
        first_switch.define(crate::versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap());
        first_switch.apply_params(&crate::versions::row18_params()).unwrap();
        assert_eq!(first_switch.faults(), Vec::<String>::new());
        assert_eq!(
            Rules { tdh_agree_mode: 0, ..first_switch.clone() }.faults(),
            ["tdhAgreeMode 1 under $6529 (3.6, 8.10)"]
        );
        assert_eq!(Rules { currency_asset: ids::asset_6529(), ..v1.clone() }.faults(), Vec::<String>::new());
        assert_eq!(currencies(), [ids::asset_fake6529(), ids::asset_6529()]);
        // Each message of `faults` is some case's: every message this file's
        // `faults_after_entry_0` can give, each instance of a loop's
        // template included, is reached by a case above, and no case gives
        // one the source does not.
        let reached: std::collections::BTreeSet<&str> = cases
            .iter()
            .chain(&later_cases)
            .chain(&v1_cases)
            .chain(&v3_cases)
            .chain(&v4_cases)
            .chain(&v5_cases)
            .chain(&v6_cases)
            .chain(&v7_cases)
            .chain(&v8_cases)
            .chain(&v8_floor_cases)
            .chain(&v10_cases)
            .chain(&marks_cases)
            .chain(&dl_cases)
            .chain(&ctl_cases)
            .chain(&ctl_work_cases)
            .chain(&asset_cases)
            .chain(&pool_cases)
            .chain(&nft_cases)
            .chain(&held_cases)
            .chain(&cap_cases)
            .chain(&handle_cases)
            .chain(&seat_cases)
            .chain(&ai_cases)
            .chain(&market_cases)
            .chain(&channels_cases)
            .chain(&panel_cases)
            .flat_map(|c| c.1.iter().copied())
            .collect();
        let templates = fault_templates();
        let mut got: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for m in &reached {
            let t = templates
                .iter()
                .find(|(t, _)| t == m)
                .or_else(|| templates.iter().find(|(t, _)| t.contains('{') && fills(t, m)))
                .unwrap_or_else(|| panic!("no fault in the source gives {m:?}"));
            *got.entry(t.0.as_str()).or_insert(0) += 1;
        }
        for (t, want) in &templates {
            let n = got.get(t.as_str()).copied().unwrap_or(0);
            match want {
                Some(want) => assert_eq!(n, *want, "the cases that reach {t:?}"),
                None => assert!(n > 0, "no case reaches {t:?}"),
            }
        }
    }

    /// Whether `m` is template `t` with each `{hole}` filled.
    fn fills(t: &str, m: &str) -> bool {
        let pieces: Vec<&str> = t.split(['{', '}']).step_by(2).collect();
        let (first, last) = (pieces[0], pieces[pieces.len() - 1]);
        if !m.starts_with(first) || !m.ends_with(last) || m.len() < first.len() + last.len() {
            return false;
        }
        let mut rest = &m[first.len()..m.len() - last.len()];
        for p in &pieces[1..pieces.len() - 1] {
            match rest.find(p) {
                Some(at) => rest = &rest[at + p.len()..],
                None => return false,
            }
        }
        true
    }

    /// Every message `faults_after_entry_0` and `later_key_faults` can
    /// give, read from this file: each `fault(` call's message (a `format!`
    /// one as its template),
    /// with how many messages it gives. A template inside a `for (..) in
    /// [..]` loop gives one per entry of the loop's array, summed over the
    /// loops that share it; one with an `{id}` hole gives one per fee
    /// resource, so at least one; any other gives one.
    fn fault_templates() -> Vec<(String, Option<usize>)> {
        let src = include_str!("rules.rs");
        let fn_body = |name: &str| {
            let start = src.find(name).unwrap();
            &src[start..start + src[start..].find("\n        bad\n    }").unwrap()]
        };
        let body = [fn_body("fn rule_faults"), fn_body("fn later_key_faults")].join("\n");
        // The body with every string literal blanked, and the literals.
        let (mut code, mut lits, mut in_str, mut from) = (String::new(), Vec::new(), false, 0);
        for (i, c) in body.char_indices() {
            if c == '"' && !body[..i].ends_with('\\') {
                if in_str {
                    lits.push((from, body[from + 1..i].to_string()));
                }
                in_str = !in_str;
                from = i;
            }
            code.push(if in_str && c != '"' { ' ' } else { c });
        }
        let close = |open: usize, a: char, b: char| -> usize {
            let mut depth = 0;
            for (i, c) in code[open..].char_indices() {
                depth += i32::from(c == a) - i32::from(c == b);
                if depth == 0 {
                    return open + i;
                }
            }
            panic!("unbalanced");
        };
        // Each array loop's block and its count of entries.
        let mut loops = Vec::new();
        for (at, _) in code.match_indices("for (") {
            let head = &code[at..at + code[at..].find('{').unwrap()];
            let Some(arr) = head.find(" in [").map(|x| at + x + 4) else { continue };
            let arr_end = close(arr, '[', ']');
            let entries = {
                let mut depth = 0;
                code[arr..arr_end]
                    .chars()
                    .filter(|c| {
                        depth += i32::from(*c == '[' || *c == '(') - i32::from(*c == ']' || *c == ')');
                        *c == '(' && depth == 2
                    })
                    .count()
            };
            let block = arr_end + code[arr_end..].find('{').unwrap();
            loops.push((block, close(block, '{', '}'), entries));
        }
        let mut out: Vec<(String, Option<usize>)> = vec![("slotsPerEpoch at least 1".into(), Some(1))];
        for (at, _) in code.match_indices("fault(") {
            let end = close(at + 5, '(', ')');
            let (_, msg) = lits.iter().rfind(|(p, _)| *p > at && *p < end).expect("a message");
            let n = if msg.contains("{id}") {
                None
            } else if msg.contains('{') {
                loops.iter().rfind(|(b, e, _)| *b < at && at < *e).map(|l| Some(l.2)).expect("a loop")
            } else {
                Some(1)
            };
            match out.iter_mut().find(|(t, _)| t == msg) {
                Some((_, Some(have))) => *have += n.expect("a loop template"),
                Some(_) => {}
                None => out.push((msg.clone(), n)),
            }
        }
        out
    }

    /// What `faults_test_only` accepts for a vector's own clock, every
    /// production path refuses: `faults`, `faults_after_entry_0`,
    /// `values_valid` and `Schedule::new`'s check, with 3.2's system-budget
    /// rule. 7.7's clock of four 6-hour slots a day, the logs' (rule
    /// version 1 with `maxRosterKeys` 2,900 and the fix at 12:00 so that its
    /// other rules hold), has a day's budget of 4 blocks.
    #[test]
    fn a_test_clock_passes_no_production_check() {
        let mut r = Rules::v1([7; 32]);
        r.slot_ms = 21_600_000;
        r.slots_per_epoch = 2;
        r.max_roster_keys = 2_900;
        r.roster_fix_ms = 43_200_000;
        let budget = "systemWorkBps holds the worst day's system work within 70% of the day's system budget (3.2)";
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        assert_eq!(r.faults(), [budget]);
        assert_eq!(r.faults_after_entry_0(None), [budget]);
        assert!(!r.values_valid());
        let entry = crate::schedule::Entry::new(1, r.params(), 0, u64::from(r.issuance_start_day) * DAY_MS);
        let sched = crate::schedule::Schedule::new(vec![entry], [7; 32]);
        assert_eq!(sched.check(), [format!("entry 0: {budget}")]);
    }

    /// Rule version 3's keys against 3.2 and this release's
    /// guards, both gone with their code (M3, M4b): at rule version 3, P
    /// from 1 to 64 is valid and 65 or more breaks the rule; vestRule 0, 3
    /// or more breaks "1 or 2" and vestRule 2 nothing; rule version 3's
    /// entry, P 4, vestRule 2, vestDivisor 90 and offRosterWorkBps 2,000,
    /// breaks no rule. Under rule version 1, which registers neither key,
    /// no value of theirs is refused, and rule set L the same; there P
    /// reads as 0 (`proposer_window`).
    #[test]
    fn rule_version_3s_values_and_no_guard() {
        let v1 = Rules::v1([7; 32]);
        let v3 = Rules { version: LIVENESS_RULE_VERSION, ..v1.clone() };
        let entry = |base: &Rules| Rules {
            proposer_window_epochs: 4,
            vest_rule: 2,
            vest_divisor: 90,
            off_roster_work_bps: 2_000,
            ..base.clone()
        };
        assert_eq!(v3.faults(), Vec::<String>::new());
        for p in [1, 4, 64] {
            let r = Rules { proposer_window_epochs: p, ..v3.clone() };
            assert_eq!((r.faults(), r.proposer_window()), (Vec::<String>::new(), p), "P {p}");
        }
        for p in [65, u16::MAX] {
            let want = ["proposerWindowEpochs at most 64 (8.2)"];
            assert_eq!(Rules { proposer_window_epochs: p, ..v3.clone() }.faults(), want, "P {p}");
        }
        for v in [0, 3, u16::MAX] {
            assert_eq!(Rules { vest_rule: v, ..v3.clone() }.faults(), ["vestRule 1 or 2 (7.4)"], "vestRule {v}");
        }
        assert_eq!(entry(&v3).faults(), Vec::<String>::new());
        assert_eq!(Rules { proposer_window_epochs: 0, ..entry(&v3) }.faults(), Vec::<String>::new());
        // Under rule version 1 the values aren't registered: no rule of
        // theirs, and P reads as 0.
        for v in [0, 3, u16::MAX] {
            assert_eq!(Rules { vest_rule: v, ..v1.clone() }.faults(), Vec::<String>::new(), "vestRule {v}");
        }
        let at1 = |p: u16, v: u16| Rules { proposer_window_epochs: p, vest_rule: v, ..v1.clone() };
        assert_eq!((at1(65, 1).faults(), at1(0, 2).faults()), (vec![], vec![]));
        assert_eq!((at1(65, 1).proposer_window(), Rules { version: 2, ..at1(4, 1) }.proposer_window()), (0, 0));
        assert_eq!(entry(&v1).faults(), Vec::<String>::new());
        let l = Rules { proposer_window_epochs: 1, vest_rule: 2, ..Rules::with_later_ops([7; 32]) };
        assert_eq!((l.faults_test_only(), l.proposer_window()), (vec![], 0));
        // The window at its edge: with the epoch it ends before, 296 + 64 +
        // 1 epochs of 4 minutes are a day and one epoch, 295 + 64 + 1
        // exactly a day.
        let window = "the proposer window within a day: (voteInclusionEpochs + proposerWindowEpochs + 1) epochs at most a day (8.2)";
        let at_edge = |i: u16| Rules { vote_inclusion_epochs: i, proposer_window_epochs: 64, ..v3.clone() }.faults();
        assert_eq!((at_edge(296), at_edge(295)), (vec![window.to_string()], vec![]));
        // The walk's capacity rule at its edge: a rate of exactly
        // maxRosterKeys fails, one above passes. The rate doesn't read
        // maxRosterKeys, which other rules then refuse.
        let capacity = "the best-effort walk takes more than maxRosterKeys accounts a day under vestRule 2 (7.4)";
        let e = entry(&v3);
        let rate = u16::try_from(e.off_roster_rate().unwrap()).unwrap();
        let has = |keys: u16| Rules { max_roster_keys: keys, ..e.clone() }.faults().iter().any(|f| f == capacity);
        assert_eq!((rate, has(rate), has(rate - 1)), (19_361, true, false));
    }

    /// 8.1's join rules' gate: open from rule
    /// version 2 on $fake6529, rule versions 3 to 5 among them, closed under
    /// rule version 1 and on $6529, after the first chain's switch at rule
    /// version 6 and at the vectors' switch at 2.
    #[test]
    fn the_join_rules_gate() {
        let v1 = Rules::v1([7; 32]);
        let at = |version: u32, currency: B32| Rules { version, currency_asset: currency, ..v1.clone() };
        let (fake, real) = (ids::asset_fake6529(), ids::asset_6529());
        assert!(!v1.grant_join_open(), "rule version 1");
        assert!(at(JOIN_RULE_VERSION, fake).grant_join_open(), "rule version 2 on $fake6529");
        assert!(at(LIVENESS_RULE_VERSION, fake).grant_join_open(), "rule version 3 on $fake6529");
        assert!(at(BACKUP_RULE_VERSION, fake).grant_join_open(), "rule version 4 on $fake6529");
        assert!(at(TDH_AGREE_RULE_VERSION, fake).grant_join_open(), "rule version 5 on $fake6529");
        assert_eq!((TDH_AGREE_RULE_VERSION, FIRST_CHAIN_SWITCH_RULE_VERSION), (5, 22));
        assert!(!at(FIRST_CHAIN_SWITCH_RULE_VERSION, real).grant_join_open(), "after the switch, rule version 22");
        assert!(!at(GRANT_JOIN_SWITCH_RULE_VERSION, real).grant_join_open(), "grantJoin's switch at rule version 3");
        assert!(!at(SWITCH_RULE_VERSION, real).grant_join_open(), "the vectors' switch at rule version 2");
        assert!(at(7, fake).grant_join_open(), "any later rule version on $fake6529");
        assert!(!Rules::with_later_ops([7; 32]).grant_join_open(), "rule set L at rule version 1");
        assert!(Rules { version: 2, ..Rules::with_later_ops([7; 32]) }.grant_join_open(), "and at 2");
    }

    /// Rule version 1 keeps every rule; one value moved past each of a few
    /// bounds breaks exactly that rule.
    #[test]
    fn values_valid_at_the_bounds() {
        let r = Rules::v1([7; 32]);
        assert_eq!(r.faults(), Vec::<String>::new());
        assert!(r.values_valid());
        // 1,000 bps of TXS's 20,000,000 RU (draft I; rule set L's 500,000).
        assert_eq!(r.system_work_ru(), 2_000_000);
        let with = |f: &dyn Fn(&mut Rules)| {
            let mut x = Rules { version: 3, min_tx_rule_version: 2, ..r.clone() };
            f(&mut x);
            x.faults()
        };
        let none = Vec::<String>::new();
        assert_eq!(with(&|_| {}), none);
        assert_eq!(with(&|x| x.min_tx_rule_version = 0), ["1 <= minTxRuleVersion <= ruleVersion"]);
        assert_eq!(with(&|x| x.min_tx_rule_version = 3), none, "up to the rule version");
        assert_eq!(with(&|x| x.min_tx_rule_version = 4), ["1 <= minTxRuleVersion <= ruleVersion"]);
        let low = ["maxTxWork at least 5,800,000, so the worst legitimate transactions fit"];
        assert_eq!(with(&|x| x.max_tx_work = MIN_MAX_TX_WORK - 1), low);
        assert_eq!(with(&|x| x.max_tx_work = MIN_MAX_TX_WORK), none);
        assert_eq!(with(&|x| x.max_tx_work = 20_000_000), none, "up to TXS's RU maximum");
        assert_eq!(with(&|x| x.max_tx_work = 20_000_001), ["maxTxWork <= the TXS RU maximum"]);
        assert_eq!(with(&|x| x.max_validity_ms = 0), ["maxValidityMs positive"]);
        assert_eq!(with(&|x| x.max_rep_reads = 257), none, "an [L] key under rule version 1");
        assert_eq!(with(&|x| x.max_settle_credits = 1_023), ["maxSettleCredits at least maxPayoutCredits"]);
        assert_eq!(with(&|x| x.payout_credit_fee = SUPPLY_CAP + 1), ["payoutCreditFee at most 21e27"]);
        assert_eq!(with(&|x| x.payout_credit_fee = SUPPLY_CAP), none);
        // 7.5's two keys at their ranges' ends.
        for days in [1, 31] {
            assert_eq!(with(&|x| x.off_roster_settle_days = days), none, "offRosterSettleDays {days}");
        }
        for bps in [1, 10_000] {
            assert_eq!(with(&|x| x.off_roster_work_bps = bps), none, "offRosterWorkBps {bps}");
        }
        assert_eq!(with(&|x| x.fees_vest = true), ["feesVest false: rule version 1 defines no vested fees"]);
        // Rule set L's keys, as its schedules check them (`faults_test_only`).
        let with_l = |f: &dyn Fn(&mut Rules)| {
            let mut x = Rules { rule_set: RuleSet::for_tests(RuleSetKind::L), ..r.clone() };
            f(&mut x);
            x.faults_test_only()
        };
        assert_eq!(with_l(&|x| x.max_rep_reads = 257), ["maxRepReads from 1 to 256"]);
        assert_eq!(with_l(&|x| x.max_rep_reads = 256), none);
        assert_eq!(
            with_l(&|x| x.max_shared_members = 17),
            ["maxSharedMembers from 1 to 16, the signature list's room"]
        );
        assert_eq!(
            with_l(&|x| x.senior_days = 0),
            ["seniorDays positive, keepWaitMs at least a day, maxMergedAliases from 1 to 8"]
        );
        assert_eq!(with(&|x| x.tx_topic_max_bytes = 4_096), none, "maxTxBytes fits");
        assert_eq!(
            with(&|x| x.tx_topic_max_bytes = 4_095),
            ["txTopicMaxItems positive and txTopicMaxBytes at least maxTxBytes, so one transaction fits a message (3.5)"]
        );
        assert_eq!(with(&|x| x.slots_per_epoch = 0), ["slotsPerEpoch at least 1"], "that alone");
        // A half-second slot breaks slotMs's rule and, with its vote
        // deadline under 500 ms, 3.2's commit rule: the reference's
        // check_rule_set lists both.
        assert_eq!(
            with(&|x| (x.slot_ms, x.block_send_ms, x.vote_deadline_ms) = (500, 100, 400)),
            [
                "slotMs is a whole number of seconds, at least 1 s",
                "a block's system commit at most 2% of the vote deadline (3.2, 8.3)"
            ]
        );
        // A slot of a second and a half, not 0, still meets every rule
        // after slotMs's: it breaks slotMs's and, under the launch vote
        // deadline, the slot order's.
        assert_eq!(
            with(&|x| x.slot_ms = 1_500),
            ["slotMs is a whole number of seconds, at least 1 s", "0 < blockSend < voteDeadline < slot"]
        );
        // A zero slot, which the rules after it divide by, is refused for
        // that alone, as slotsPerEpoch 0 is (3.2,
        // the draft rules lines 38214-38218, invalidSchedules[136]).
        assert_eq!(
            with(&|x| x.slot_ms = 0),
            ["slotMs is a whole number of seconds, at least 1 s"],
            "that alone, no division by zero"
        );
    }
}
