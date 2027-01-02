//! RuleParams (CHAIN-SPEC 3.2): a rule set's values as keyed CE values.
//!
//! ```text
//! RuleParam     = (uint16 key, bytes value)        value: CE of the key's type, at most 64 bytes
//! RuleParams v1 = uint16 0x4110 || uint16 1 || set<RuleParam>    keys strictly ascending, at most 256
//! paramsHash    = H("6529.RuleParams.v1", bytes32 keccak256(CE(RuleParams v1)))
//! ```
//!
//! `Rules::params` gives every key a rule version registers with its value,
//! entry 0's params: rule version 1's 81, or rule set L's 103 (CHAIN-SPEC
//! appendix A), which adds 3.2's 22 \[L\] keys for the vectors of \[L\]
//! text. `Rules::apply_params` applies an entry's params over the rule set
//! before it: a later entry sets only the keys it changes.
//! `Rules::from_params` builds entry 0's rule set, which sets every key
//! its rule version registers. A key the rule version does not register,
//! or a value that does not decode exactly under its key's type, is
//! refused; `Rules::faults` then checks 3.2's rules on the values.
//!
//! The schedule itself (3.3, 3.4: entries, `ruleScheduleRoot`, the slot
//! clock, the release list's value entries) is `schedule`'s.

use crate::hash::{keccak256, Abi, B32};
use crate::rules::{
    EthStart, FeeResourceParams, IncidentLadder, Rules, SectionCap, FIRST_CHAIN_SWITCH_RULE_VERSION,
    GRANT_JOIN_SWITCH_RULE_VERSION, SECTIONS,
};

mod nft_agreement;
mod nft_bridge;
pub use nft_agreement::{nft_agreement_entry, KEYS_NFT_AGREEMENTS};
pub use nft_bridge::{
    nft_bridge_entry, NftBridgeParam, KEYS_NFT_BRIDGES, MAX_NFT_BRIDGES, NFT_BRIDGE_BASE, NFT_RETURN_WAIT_MS,
    NFT_WINDOW_SEC,
};

/// RuleParams' schema ID.
pub const SCHEMA_RULE_PARAMS: u16 = 0x4110;

/// The most keys one RuleParams holds, and the longest value.
pub const MAX_PARAMS: usize = 256;
pub const MAX_VALUE_BYTES: usize = 64;

/// `sectionCap.n` is key `0x0210 + n`; `feeResource.id` is `0x0710 + id`,
/// ids 1 to 239.
pub const SECTION_CAP_BASE: u16 = 0x0210;
pub const FEE_RESOURCE_BASE: u16 = 0x0710;
pub const MAX_FEE_RESOURCE_ID: u8 = 239;

/// One key's value, as `(key, CE bytes)`.
pub type Param = (u16, Vec<u8>);

/// A key's CE type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ce {
    U8,
    U16,
    U32,
    U64,
    U128,
    Bool,
    SectionCap,
    FeeResource,
    IncidentLadder,
    /// bytes32: currencyAsset's (0x0909).
    Bytes32,
    /// ethStart's (0x1201, rule version 13): `EthStart(uint64 number,
    /// bytes32 hash, uint64 timestamp)`.
    EthStart,
    /// ethLine.<i>'s (0x1221-0x1240, rule version 18): `EthLineParam(address
    /// account, bytes32 codeHash, uint8 role, uint8 rank, uint8 share,
    /// uint64 lastBlock)`, 63 bytes (`eth_lines::EthLineParam`).
    EthLine,
    /// bridgeLine.<i>'s (0x0F61-0x0F68, rule version 18): `(uint8 kind,
    /// uint8 status, uint8 decimals, address remoteToken, uint8
    /// symbolLength, bytes11 symbol, uint128 cap, uint96 minAmount)`, 63
    /// bytes (`bridge::BridgeLineKey`).
    BridgeLine,
    /// bridgeLineContracts.<i>'s (0x0F71-0x0F78, rule version 18): three
    /// addresses, 60 bytes (`bridge::BridgeContractsKey`).
    BridgeContracts,
    /// Two Ethereum line numbers and a closing flag (NF6.13).
    NftBridge,
    /// address: approvalsContract's (0x063A, rule version 18).
    Address,
}

impl Ce {
    /// The CE length: every type of 3.2 has a fixed one.
    pub const fn width(self) -> usize {
        match self {
            Ce::U8 | Ce::Bool => 1,
            Ce::U16 => 2,
            Ce::U32 => 4,
            Ce::U64 => 8,
            Ce::U128 => 16,
            Ce::SectionCap => 14,
            Ce::FeeResource => 37,
            Ce::IncidentLadder => 10,
            Ce::Bytes32 => 32,
            Ce::EthStart => 48,
            Ce::EthLine | Ce::BridgeLine => 63,
            Ce::NftBridge => NftBridgeParam::LEN,
            Ce::BridgeContracts => 60,
            Ce::Address => 20,
        }
    }

    /// The type's name as CHAIN-SPEC writes it.
    pub const fn name(self) -> &'static str {
        match self {
            Ce::U8 => "uint8",
            Ce::U16 => "uint16",
            Ce::U32 => "uint32",
            Ce::U64 => "uint64",
            Ce::U128 => "uint128",
            Ce::Bool => "bool",
            Ce::SectionCap => "SectionCap",
            Ce::FeeResource => "FeeResource",
            Ce::IncidentLadder => "IncidentLadder",
            Ce::Bytes32 => "bytes32",
            Ce::EthStart => "EthStart",
            Ce::EthLine => "EthLineParam",
            Ce::BridgeLine => "BridgeLineKey",
            Ce::NftBridge => "NftBridgeParam",
            Ce::BridgeContracts => "BridgeContractsKey",
            Ce::Address => "address",
        }
    }
}

/// Why an entry's params were refused, in the reference's words
/// (`decode_params`, and `Schedule.check` for a missing key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// Keys not strictly ascending, a duplicate included (0x010C).
    NotAscending,
    /// A key the rule version does not register (0x010D).
    NotRegistered(u16),
    /// A value longer than its key's type (0x0102).
    Trailing(u16),
    /// A value shorter than its key's type (0x0101, "short input").
    Short(u16),
    /// A bool other than 0 or 1 (0x0101, "bool").
    Bool(u16),
    /// A value its key's field can't hold.
    BadValue(u16),
    /// More than 256 keys, or a value over 64 bytes.
    TooLarge,
    /// Entry 0 without a value for this many registered keys.
    Missing(usize),
}

impl ParamError {
    /// The reference's reason: what the vectors' `failures` say after
    /// "entry n: ".
    pub fn why(&self) -> String {
        match self {
            ParamError::NotAscending => "keys strictly ascending".into(),
            ParamError::NotRegistered(k) => format!("key 0x{k:04X} not registered"),
            ParamError::Trailing(_) => "trailing bytes".into(),
            ParamError::Short(_) => "short input".into(),
            ParamError::Bool(_) => "bool".into(),
            ParamError::BadValue(k) => format!("key 0x{k:04X}: a value that does not decode"),
            ParamError::TooLarge => "more than 256 keys or a value over 64 bytes".into(),
            ParamError::Missing(n) => format!("{n} registered keys without a value"),
        }
    }
}

impl core::fmt::Display for ParamError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.why())
    }
}

impl std::error::Error for ParamError {}

macro_rules! integer_keys {
    ($($key:literal $name:literal $ce:ident $field:ident;)*) => {
        /// Rule version 1's keys with an integer value: key, name, type.
        pub const INTEGER_KEYS: &[(u16, &str, Ce)] = &[$(($key, $name, Ce::$ce)),*];

        fn get_integer(r: &Rules, key: u16) -> Option<u128> {
            match key {
                $($key => u128::try_from(r.$field).ok(),)*
                _ => None,
            }
        }

        fn set_integer(r: &mut Rules, key: u16, v: u128) -> Option<()> {
            match key {
                $($key => r.$field = v.try_into().ok()?,)*
                _ => return None,
            }
            Some(())
        }
    };
}

integer_keys! {
    0x0101 "slotMs" U32 slot_ms;
    0x0102 "slotsPerEpoch" U16 slots_per_epoch;
    0x0103 "blockSendMs" U32 block_send_ms;
    0x0104 "voteDeadlineMs" U32 vote_deadline_ms;
    0x0105 "backupDelayMs" U32 backup_delay_ms;
    0x0201 "blockMaxBytes" U32 block_max_bytes;
    0x0202 "blockMaxHomeBytes" U32 block_max_home_bytes;
    0x0203 "paddedVoteBytes" U32 padded_vote_bytes;
    0x0204 "maxTxBytes" U32 max_tx_bytes;
    0x0205 "consensusReserveBytes" U32 consensus_reserve_bytes;
    0x0301 "holdMs" U32 hold_ms;
    0x0302 "aggregateForwardBound" U16 aggregate_forward_bound;
    0x0303 "voteMsgsPerVoteMessage" U16 vote_msgs_per_vote_message;
    0x0304 "voteMessagesPerCommittee" U16 vote_messages_per_committee;
    0x0305 "blockTopicDegree" U16 block_topic_degree;
    0x0306 "txTopicDegree" U16 tx_topic_degree;
    0x0307 "blockPushCount" U16 block_push_count;
    0x0308 "sessionClientsPerHome" U16 session_clients_per_home;
    0x0309 "voteSubnets" U16 vote_subnets;
    0x030A "holdRandomWaitMs" U32 hold_random_wait_ms;
    0x030B "txTopicMaxItems" U16 tx_topic_max_items;
    0x030C "txTopicMaxBytes" U32 tx_topic_max_bytes;
    0x0401 "committeeCap" U16 committee_cap;
    0x0402 "maxCommitteesPerSlot" U16 max_committees_per_slot;
    0x0403 "minVoteWeight" U64 min_vote_weight;
    0x0404 "voteInclusionEpochs" U16 vote_inclusion_epochs;
    0x0405 "maxValidatorKeysPerAccount" U16 max_validator_keys_per_account;
    0x0406 "maxRosterKeys" U16 max_roster_keys;
    0x0407 "rosterFixMs" U32 roster_fix_ms;
    0x0408 "faultWindowDays" U16 fault_window_days;
    0x040A "faultExclusionFrom" U8 fault_exclusion_from;
    0x040B "safetyExclusion" U8 safety_exclusion;
    0x040C "proposerWindowEpochs" U16 proposer_window_epochs;
    0x0501 "forkChoiceVersion" U16 fork_choice_version;
    0x0502 "proposerBoostPct" U16 proposer_boost_pct;
    0x0503 "finalityNum" U16 finality_num;
    0x0504 "finalityDen" U16 finality_den;
    0x0505 "floorNum" U16 floor_num;
    0x0506 "floorDen" U16 floor_den;
    0x0507 "activeWindowMs" U64 active_window_ms;
    0x0508 "leaseMs" U64 lease_ms;
    0x0509 "capBps" U16 cap_bps;
    0x050A "capMinParties" U16 cap_min_parties;
    0x050B "proposerBoostWindowBps" U16 proposer_boost_window_bps;
    0x0601 "minTxRuleVersion" U32 min_tx_rule_version;
    0x0602 "maxValidityMs" U64 max_validity_ms;
    0x0603 "maxTxWork" U64 max_tx_work;
    0x0604 "nonceWindow" U16 nonce_window;
    0x0605 "maxSessionLifetimeMs" U64 max_session_lifetime_ms;
    0x0606 "maxSessionKeys" U16 max_session_keys;
    0x0607 "maxGrants" U16 max_grants;
    0x0608 "maxRatingsPerRater" U32 max_ratings_per_rater;
    0x0609 "maxVoteAbs" U64 max_vote_abs;
    0x060A "handleCooldownMs" U64 handle_cooldown_ms;
    0x060B "handleAdoptionWindowMs" U64 handle_adoption_window_ms;
    0x060C "pendingExpiryMs" U64 pending_expiry_ms;
    0x060D "maxPendingPerSender" U16 max_pending_per_sender;
    0x060E "maxPendingPerRecipient" U16 max_pending_per_recipient;
    0x060F "maxPayoutRecipients" U16 max_payout_recipients;
    0x0610 "maxPayoutCredits" U16 max_payout_credits;
    0x0611 "recoveryDelayMs" U64 recovery_delay_ms;
    0x0612 "minPendingAmount" U128 min_pending_amount;
    0x0613 "maxWalletsPerIdentity" U8 max_wallets_per_identity;
    0x0614 "maxSharedMembers" U8 max_shared_members;
    0x0615 "policyDelayMs" U64 policy_delay_ms;
    0x0616 "maxProposalMs" U64 max_proposal_ms;
    0x0617 "maxOpenProposals" U8 max_open_proposals;
    0x0618 "seniorDays" U8 senior_days;
    0x0619 "keepWaitMs" U64 keep_wait_ms;
    0x061A "maxMergedAliases" U8 max_merged_aliases;
    0x061C "rejoinWaitMs" U64 rejoin_wait_ms;
    0x061D "importRecordsPerBlock" U32 import_records_per_block;
    0x061E "memberChangeDelayMs" U64 member_change_delay_ms;
    0x0640 "maxRepReads" U16 max_rep_reads;
    0x0649 "proposalFormsFromRuleVersion" U32 proposal_forms_from_rule_version;
    0x0650 "policyFeePerDay" U128 policy_fee_per_day;
    0x0651 "maxSponsorMs" U64 max_sponsor_ms;
    0x0652 "sponsorFailStrikes" U8 sponsor_fail_strikes;
    0x0653 "maxEscrowMs" U64 max_escrow_ms;
    0x0655 "escrowSettleMarginMs" U64 escrow_settle_margin_ms;
    0x0656 "escrowEndRetries" U8 escrow_end_retries;
    0x065C "heldFromRuleVersion" U32 held_from_rule_version;
    0x065D "handleMinTdh" U64 handle_min_tdh;
    0x065E "handleClaimWaitMs" U64 handle_claim_wait_ms;
    0x065F "handleSeasonDays" U16 handle_season_days;
    0x0661 "maxDecisionsPerWave" U16 max_decisions_per_wave;
    0x0662 "maxEntriesPerAuthor" U8 max_entries_per_author;
    0x0663 "minGapMs" U64 min_gap_ms;
    0x0664 "maxGapMs" U64 max_gap_ms;
    0x0665 "maxTimeLockMs" U64 max_time_lock_ms;
    0x0666 "maxLivePauses" U16 max_live_pauses;
    0x0667 "maxActiveEntries" U16 max_active_entries;
    0x0668 "maxVotesPerVoter" U16 max_votes_per_voter;
    0x0680 "maxGranteesPerTx" U16 max_grantees_per_tx;
    0x0681 "maxGrantsPerGrantor" U32 max_grants_per_grantor;
    0x0682 "maxScopeItems" U8 max_scope_items;
    0x0683 "maxNarrowScopes" U16 max_narrow_scopes;
    0x0684 "maxRevokesPerTx" U8 max_revokes_per_tx;
    0x0685 "minGrantAmount" U64 min_grant_amount;
    0x0686 "grantScanWaitMs" U64 grant_scan_wait_ms;
    0x0690 "everydayReserve" U128 everyday_reserve;
    0x0691 "holdWindowFactor" U16 hold_window_factor;
    0x0692 "holdDelayMs" U64 hold_delay_ms;
    0x0693 "holdLifeMs" U64 hold_life_ms;
    0x0694 "walletCosignFromRuleVersion" U32 wallet_cosign_from_rule_version;
    0x0696 "handleMinLevel" U16 handle_min_level;
    // Contract wallets' approvals (P61 "6529 Approvals v2 on Ethereum: rule
    // version 18"), which the row that opens them registers
    // (`KEYS_APPROVALS`); approvalsContract, an address, is its own type.
    0x0639 "ethApprovalLifetimeMs" U64 eth_approval_lifetime_ms;
    0x063B "approvalFactsUntil" U64 approval_facts_until;
    0x0701 "byteRu" U32 byte_ru;
    0x0702 "stateRuPerByte" U32 state_ru_per_byte;
    0x0801 "systemWorkBps" U16 system_work_bps;
    0x0802 "systemChunkItems" U32 system_chunk_items;
    0x0803 "deadlineWorkBps" U16 deadline_work_bps;
    0x0804 "reclaimItemsMax" U16 reclaim_items_max;
    0x0901 "issuanceRule" U16 issuance_rule;
    0x0902 "issuanceStartDay" U32 issuance_start_day;
    0x0903 "proposerShareBps" U16 proposer_share_bps;
    0x0904 "vestDivisor" U16 vest_divisor;
    0x0905 "vestDust" U128 vest_dust;
    0x0907 "payoutCreditFee" U128 payout_credit_fee;
    0x0908 "maxSettleCredits" U32 max_settle_credits;
    0x090A "offRosterSettleDays" U16 off_roster_settle_days;
    0x090B "offRosterWorkBps" U16 off_roster_work_bps;
    0x090C "vestRule" U16 vest_rule;
    0x090D "awardWalkDaysMax" U16 award_walk_days_max;
    0x0A01 "tdhApplyFromMs" U32 tdh_apply_from_ms;
    0x0A02 "randaoKeepMs" U64 randao_keep_ms;
    0x0A03 "bodyRetentionFloorDays" U16 body_retention_floor_days;
    0x0A04 "tdhAgreeMode" U8 tdh_agree_mode;
    0x0A05 "tdhPendingDays" U16 tdh_pending_days;
    0x0A06 "tdhAttestItemsMax" U16 tdh_attest_items_max;
    0x0A07 "tdhAttestKeysMax" U16 tdh_attest_keys_max;
    0x0A08 "tdhFloorNum" U16 tdh_floor_num;
    0x0A09 "tdhFloorDen" U16 tdh_floor_den;
    0x0B6D "auditRefMax" U8 audit_ref_max;
    0x1005 "assetCreateFee" U128 asset_create_fee;
    // Rule version 12's 6529 NFT (catalogue F.7, NF1.9).
    0x1001 "maxMintRecipients" U16 max_mint_recipients;
    0x1002 "maxRoyaltyBps" U16 max_royalty_bps;
    0x1006 "collectionCreateFee" U128 collection_create_fee;
    0x1010 "maxWorkCreators" U8 max_work_creators;
    0x1011 "maxWorkClasses" U8 max_work_classes;
    0x1012 "maxSplitRecipients" U8 max_split_recipients;
    0x1013 "maxMintUnits" U16 max_mint_units;
    0x1017 "draftLifeMs" U64 draft_life_ms;
    0x1018 "workCreateFee" U128 work_create_fee;
    0x1019 "maxWindowMs" U64 max_window_ms;
    // Its held sends (catalogue NF1.9).
    0x1014 "maxReceiptsPerRecipient" U32 max_receipts_per_recipient;
    0x1015 "maxReceiptsPerSender" U32 max_receipts_per_sender;
    0x1016 "receiptExpiryMs" U64 receipt_expiry_ms;
    0x0654 "maxAllowanceMs" U64 max_allowance_ms;
    0x0D01 "standingMaxSeats" U16 standing_max_seats;
    0x0D02 "standingMinDays" U16 standing_min_days;
    0x0D03 "standingNoticeDays" U16 standing_notice_days;
    0x0D04 "standingNoticeMaxDays" U16 standing_notice_max_days;
    0x0D05 "standingNoticeBytesPerDay" U64 standing_notice_bytes_per_day;
    0x0D06 "standingClaimWindowDays" U16 standing_claim_window_days;
    0x0D09 "standingMaxNodes" U8 standing_max_nodes;
    0x0D0A "standingWindowDays" U8 standing_window_days;
    0x0D0B "standingSwapDays" U8 standing_swap_days;
    0x0D0C "maxParticipants" U16 max_participants;
    0x0D0D "storeAuditDays" U8 store_audit_days;
    0x0D0E "storeJoinOpenings" U8 store_join_openings;
    0x0D0F "storeAuditOpenings" U8 store_audit_openings;
    0x0D11 "storeSeedKeepDays" U16 store_seed_keep_days;
    0x0D12 "storeMinBytes" U64 store_min_bytes;
    0x0D13 "storeMaxBytes" U64 store_max_bytes;
    0x0D14 "storeMoveMinDays" U8 store_move_min_days;
    0x0D16 "maxAttesters" U8 max_attesters;
    0x0D17 "storeRevealShareBps" U16 store_reveal_share_bps;
    0x0D18 "standingSeedLeadMs" U64 standing_seed_lead_ms;
    0x1027 "maxBatchFills" U8 max_batch_fills;
    0x1030 "maxMachineStates" U8 max_machine_states;
    0x1031 "maxMachineTransitions" U8 max_machine_transitions;
    0x1032 "maxScriptBytes" U32 max_script_bytes;
    0x1033 "maxLibraryBytes" U32 max_library_bytes;
    0x1034 "maxScriptDeps" U8 max_script_deps;
    0x1035 "maxAttestBodyBytes" U16 max_attest_body_bytes;
    0x1036 "maxAttestSlots" U8 max_attest_slots;
    0x1039 "maxMirrors" U8 max_mirrors;
    0x103B "endowDrawBps" U16 endow_draw_bps;
    0x103C "endowDrawGapMs" U64 endow_draw_gap_ms;
    0x103D "endowHolderAgeMs" U64 endow_holder_age_ms;
    0x1040 "maxGrantsPerUnit" U8 max_grants_per_unit;
    0x1041 "maxGrantMs" U64 max_grant_ms;
    0x1042 "maxLockMs" U64 max_lock_ms;
    0x1048 "maxSlotsPerWork" U8 max_slots_per_work;
    0x1049 "maxRecipesPerWork" U8 max_recipes_per_work;
    0x104a "maxRecipeInputs" U8 max_recipe_inputs;
    0x104b "maxRecipeOutputs" U8 max_recipe_outputs;
    0x104d "maxCitations" U8 max_citations;
    0x1052 "maxLienMs" U64 max_lien_ms;
    0x1053 "lienOfferMs" U64 lien_offer_ms;
    0x1054 "minRefiMs" U64 min_refi_ms;
    0x1055 "maxRefiMs" U64 max_refi_ms;
    0x1056 "approvalLifeMs" U64 approval_life_ms;
    0x1063 "maxNftBridges" U8 max_nft_bridges;
    0x1064 "nftWindowSec" U64 nft_window_sec;
    0x1065 "nftReturnWaitMs" U64 nft_return_wait_ms;
    0x1068 "maxSetMembers" U8 max_set_members;
    0x1069 "custodyMaxMs" U64 custody_max_ms;
    0x1202 "ethMinAgeMs" U32 eth_min_age_ms;
    0x1203 "ethKnownUntil" U64 eth_known_until;
    0x1206 "ethHeaderKeepMs" U64 eth_header_keep_ms;
    0x1207 "ethProofKeepMs" U64 eth_proof_keep_ms;
    0x1208 "maxEthStepBytes" U32 max_eth_step_bytes;
    0x1209 "ethInputFrozen" U8 eth_input_frozen;
    0x120E "ethChainId" U64 eth_chain_id;
    0x120F "ethGridBlocks" U32 eth_grid_blocks;
    0x1210 "ethAttestWindow" U16 eth_attest_window;
    0x1211 "ethAttestItemsMax" U16 eth_attest_items_max;
    // Rule version 18's listed contracts, outbox and bridge (P61 1.24 to
    // 1.26).
    0x120A "maxEthLines" U16 max_eth_lines;
    0x120B "ethLineProofMs" U64 eth_line_proof_ms;
    0x0F45 "outboxValueRegister" U16 outbox_value_register;
    0x0F48 "outboxEndTries" U8 outbox_end_tries;
    0x0F20 "bridgeWindowSec" U64 bridge_window_sec;
    0x0F21 "maxBridgeLines" U16 max_bridge_lines;
    0x0F22 "maxLineContracts" U8 max_line_contracts;
    0x0F26 "bridgeMinDivisor" U32 bridge_min_divisor;
    // Rule version 18's decision export and delivery jobs (P61 1.31).
    0x0F40 "outboxWindowMinSec" U32 outbox_window_min_sec;
    0x0F41 "outboxWindowMaxSec" U32 outbox_window_max_sec;
    0x0F42 "outboxNoticeMaxSec" U32 outbox_notice_max_sec;
    0x0F46 "outboxOpenRegister" U16 outbox_open_register;
    0x0F49 "exportClaimWindowMs" U64 export_claim_window_ms;
    0x0F4A "deliveryOpen" U8 delivery_open;
    0x0F4B "exportNoticeMinSec" U32 export_notice_min_sec;
    // Rule version 14's market (catalogue F.7, NF2.9).
    0x1003 "maxOpenOrdersPerMaker" U16 max_open_orders_per_maker;
    0x1004 "maxOrderMs" U64 max_order_ms;
    // Rule version 19's pools (P61 "Pools", catalogue F.7).
    0x1007 "poolCreateFee" U128 pool_create_fee;
    0x1009 "minLiquidity" U64 min_liquidity;
    // 6529 AI's paid channels (P61 "6529 AI's paid channels: rule version
    // 15"), which row 15 registers (`KEYS_ROW15_ADDED`).
    0x0B60 "chMinDeposit" U128 ch_min_deposit;
    0x0B61 "chMaxDeposit" U128 ch_max_deposit;
    0x0B63 "chMinLifetime" U64 ch_min_lifetime;
    0x0B64 "chMaxLifetime" U64 ch_max_lifetime;
    0x0B65 "chGrace" U64 ch_grace;
    0x0B6F "gapMinMs" U64 gap_min_ms;
    // The network account (P61 "The network account and the Main Stage",
    // rule version 19, proposed), which the row that opens it registers
    // (`KEYS_NETWORK`).
    0x0643 "networkSlowNum" U16 network_slow_num;
    0x0644 "networkSlowDen" U16 network_slow_den;
    0x0645 "networkDelayMs" U64 network_delay_ms;
    0x0646 "networkProposeBps" U16 network_propose_bps;
}

/// feesVest, the one bool key.
pub const FEES_VEST: u16 = 0x0906;

/// incidentLadder, the one IncidentLadder key (CHAIN-SPEC 3.2, 8.5).
pub const INCIDENT_LADDER: u16 = 0x0409;

/// currencyAsset, the one bytes32 key (CHAIN-SPEC 3.2, 3.6): the asset
/// BALANCE_TRANSFER moves and fees are paid in, $fake6529 in rule version 1.
pub const CURRENCY_ASSET: u16 = 0x0909;

/// Rule version 3's keys (3.3, the reference's
/// KEYS_V3): proposerWindowEpochs (8.2, D180) and vestRule (7.4, D181).
/// Rule versions 1 and 2 don't register them, nor does rule set L.
pub const KEYS_V3: [u16; 2] = [0x040C, 0x090C];

/// Whether `key` is one of rule version 3's keys (`KEYS_V3`).
pub const fn is_v3_key(key: u16) -> bool {
    matches!(key, 0x040C | 0x090C)
}

/// backupDelayMs (0x0105, uint32, 8.2 from rule version 4): when a slot's
/// backup may make its block; 0, no backup.
pub const BACKUP_DELAY_MS: u16 = 0x0105;

/// Rule version 4's key (3.3, the reference's KEYS_V4): backupDelayMs.
/// Rule versions 1 to 3 don't register it, nor does rule set L.
pub const KEYS_V4: [u16; 1] = [BACKUP_DELAY_MS];

/// Whether `key` is one of rule version 4's keys (`KEYS_V4`).
pub const fn is_v4_key(key: u16) -> bool {
    key == BACKUP_DELAY_MS
}

/// tdhAgreeMode (0x0A04, uint8, 8.10 from rule version 5): 0 the equality
/// rule, 1 the attestation bar.
pub const TDH_AGREE_MODE: u16 = 0x0A04;

/// Rule version 5's keys (3.3, 8.10; the one-chain design 2.3):
/// tdhAgreeMode, tdhPendingDays, tdhAttestItemsMax, tdhAttestKeysMax,
/// tdhFloorNum and tdhFloorDen. Rule versions 1 to 4 don't register them,
/// nor does rule set L; rule version 5 and the switch after it do.
pub const KEYS_V5: [u16; 6] = [TDH_AGREE_MODE, 0x0A05, 0x0A06, 0x0A07, 0x0A08, 0x0A09];

/// Whether `key` is one of rule version 5's keys (`KEYS_V5`).
pub const fn is_v5_key(key: u16) -> bool {
    matches!(key, 0x0A04..=0x0A09)
}

/// importFileHash (0x061B, bytes32, [6]): the keccak256 of the Identities
/// v1 file a release carries, which the identity import writes (1.14); a
/// rule key, never a list value (3.3).
pub const IMPORT_FILE_HASH: u16 = 0x061B;

/// rejoinWaitMs (0x061C, uint64, [6]): a wallet removed from an identity
/// waits this long before it joins another or creates one (1.14). Native
/// membership's key: a rule set that registers it has native membership
/// (`Rules::native_membership`).
pub const REJOIN_WAIT_MS: u16 = 0x061C;

/// importRecordsPerBlock (0x061D, uint32, [6]): the most records the
/// identity import writes in a block (1.14).
pub const IMPORT_RECORDS_PER_BLOCK: u16 = 0x061D;

/// awardWalkDaysMax (0x090D, uint16, [6]): the most days the settle's walk
/// catches up in one settle (7.5, P61 draft A); rule version 6's entry sets
/// 7, from 1 to 31.
pub const AWARD_WALK_DAYS_MAX: u16 = 0x090D;

/// Rule version 6's own keys, marked [6] in 3.2 (1.14, 7.5): importFileHash,
/// rejoinWaitMs, importRecordsPerBlock and awardWalkDaysMax. Rule versions
/// 1 to 5 don't register them, nor does rule set L.
pub const KEYS_V6: [u16; 4] = [IMPORT_FILE_HASH, REJOIN_WAIT_MS, IMPORT_RECORDS_PER_BLOCK, AWARD_WALK_DAYS_MAX];

/// Whether `key` is one of rule version 6's own keys (`KEYS_V6`).
pub const fn is_v6_key(key: u16) -> bool {
    matches!(key, 0x061B..=0x061D | AWARD_WALK_DAYS_MAX)
}

/// Every key rule version 6 registers beyond rule version 5's (1.14, 3.2):
/// the [L] keys of sessions, grants, ratings and the handle cooldown
/// (0x0605-0x060A) and of identities (0x0613), and `KEYS_V6`, keys
/// ascending. Not
/// handleAdoptionWindowMs (no legacy adoption), the pending keys (no
/// pending credits), 5.7's seniorDays, keepWaitMs and maxMergedAliases (no
/// binding that follows the TDH day), or the policy keys.
pub const KEYS_ROW6: [u16; 11] = [
    0x0605,
    0x0606,
    0x0607,
    0x0608,
    0x0609,
    0x060A,
    MAX_WALLETS_PER_IDENTITY,
    IMPORT_FILE_HASH,
    REJOIN_WAIT_MS,
    IMPORT_RECORDS_PER_BLOCK,
    AWARD_WALK_DAYS_MAX,
];

/// wavesImportFileHash (0x0660, bytes32, [7]): the keccak256 of the Waves v1
/// file a release carries, which the waves import writes (P61 1.15, 4.7); a
/// rule key, never a list value (3.3). The waves key: a rule set that
/// registers it has waves (`Rules::waves`).
pub const WAVES_IMPORT_FILE_HASH: u16 = 0x0660;

/// Rule version 7's own keys, marked [7] in 3.2 (1.15, 1.16):
/// wavesImportFileHash, maxDecisionsPerWave, maxEntriesPerAuthor, minGapMs,
/// maxGapMs, maxTimeLockMs, maxLivePauses, maxActiveEntries and
/// maxVotesPerVoter. Rule versions 1 to 6 don't register them, nor does rule
/// set L.
pub const KEYS_V7: [u16; 9] = [0x0660, 0x0661, 0x0662, 0x0663, 0x0664, 0x0665, 0x0666, 0x0667, 0x0668];

/// Whether `key` is one of rule version 7's own keys (`KEYS_V7`).
pub const fn is_v7_key(key: u16) -> bool {
    matches!(key, 0x0660..=0x0668)
}

/// Every key rule version 7 registers beyond rule version 6's (1.15):
/// `KEYS_V7`. Its entry also sets importRecordsPerBlock (row 6's key) to
/// 7,600 (`waves::ENTRY`).
pub const KEYS_ROW7: [u16; 9] = KEYS_V7;

/// handleFixFileHash (0x0695, bytes32, [13]): the keccak256 of the Handle
/// fixes v1 file a release carries, whose run gives lost handles back, or
/// 0 for none (P61 "Handle corrections: rule version 13", 3.2 and 4.7, at
/// the reference); a rule key, never a list value (3.3). No rule
/// version registers it until the row that opens the handle corrections
/// lists `handle_fix::KEYS` as its `keys_added`, and its `define` calls
/// `handle_fix::open`; nor does rule set L.
pub const HANDLE_FIX_FILE_HASH: u16 = 0x0695;

/// Whether `key` is the handle corrections' key (`handle_fix::KEYS`).
pub const fn is_handle_fix_key(key: u16) -> bool {
    key == HANDLE_FIX_FILE_HASH
}

/// maxGranteesPerTx (0x0680, uint16, [pTDH]): the pTDH row's key. A rule
/// set that registers it has proxy TDH (`Rules::ptdh`).
pub const MAX_GRANTEES_PER_TX: u16 = 0x0680;

/// The pTDH row's own keys, marked [pTDH] in 3.2 (P65 section 11):
/// maxGranteesPerTx, maxGrantsPerGrantor, maxScopeItems, maxNarrowScopes,
/// maxRevokesPerTx, minGrantAmount and grantScanWaitMs. No rule version
/// before the pTDH row registers them, nor does rule set L. Its entry also
/// sets maxVotesPerVoter, row 7's key (`ptdh::ENTRY`).
pub const KEYS_PTDH: [u16; 7] = [0x0680, 0x0681, 0x0682, 0x0683, 0x0684, 0x0685, 0x0686];

/// The keys a row that opens the identity merges registers (P61, "Identity
/// merges: rule version 10"): maxMergedAliases (0x061A), an [L] key that
/// rows 6 to 9 leave out (`KEYS_ROW6`), set to 8 by the row's entry
/// (`merges::ENTRY`). Row 10 registers it (`KEYS_ROW10`).
pub const KEYS_MERGES: [u16; 1] = [0x061A];

/// handleMinTdh (0x065D, uint64, [8]): the handle limits' key. A rule set
/// that registers it limits handle claims by TDH (`Rules::handle_limits`).
pub const HANDLE_MIN_TDH: u16 = 0x065D;

/// Handle claims limited by TDH (P61, rule version 8): handleMinTdh,
/// handleClaimWaitMs and handleSeasonDays. Row 8 lists them; no rule
/// version before it registers them, nor does rule set L. Their entry
/// values are `handles::ENTRY`.
pub const KEYS_HANDLES: [u16; 3] = [0x065D, 0x065E, 0x065F];

/// Minimum level for an ordinary handle. Its registration selects the Rule 21 claim rules.
pub const HANDLE_MIN_LEVEL: u16 = 0x0696;

/// Keys 3.2's table names that no row of the first chain's table registers
/// yet: until a row lists them they are no rule version's, not rule version
/// 1's (`registered_keys`). A family whose keys are in 3.2's table before
/// its row is composed lists them here, and its row's composition takes
/// them out. Row 8 lists the handle limits' keys, row 9 the wallet rules'
/// everydayReserve (`KEYS_WALLET_RULES`) and row 11 escrow's, the fee
/// sponsors', held transfers' and the identity control rule's
/// (`KEYS_ROW11_ADDED`). 6529 AI's part A AUDIT_REF_MAX waits for its
/// proved-class row: rule version 12's model list takes no AuditRef as a
/// rule of its own and registers no key (`KEYS_AI_MODELS`). Row 13 lists
/// the Ethereum input's (`KEYS_ETHIN`, in `KEYS_ROW13_ADDED`). Row 15
/// registers proposal actions' gate key and the paid channels' five
/// (`KEYS_ROW15_ADDED`).
pub const KEYS_NOT_OPENED: [u16; 0] = [];

/// proposalFormsFromRuleVersion (0x0649, uint32, [15]): proposal actions'
/// gate key (P61, "Shared account rule changes by proposal, and member
/// approvals: rule version 15", proposed). A PROPOSAL_APPROVE or
/// PROPOSAL_EXECUTE at opVersion 1 signed for a lower rule version fails
/// 0x2215 at step 9. A rule set that doesn't register it gates nothing.
pub const PROPOSAL_FORMS_FROM_RULE_VERSION: u16 = 0x0649;

/// Whether `key` is proposal actions' own key (0x0649): no [L] key, and not
/// rule set L's.
pub const fn is_proposal_actions_key(key: u16) -> bool {
    key == PROPOSAL_FORMS_FROM_RULE_VERSION
}

/// Whether `key` is one of the handle limits' keys (`KEYS_HANDLES`).
pub const fn is_handles_key(key: u16) -> bool {
    matches!(key, 0x065D..=0x065F)
}

/// Whether `key` is one of the pTDH row's own keys (`KEYS_PTDH`).
pub const fn is_ptdh_key(key: u16) -> bool {
    matches!(key, 0x0680..=0x0686)
}

/// The AI row's own keys (P61 1.17): none. The rule version that opens the
/// row registers the keys of the one before it and those the other
/// families it opens add (`ai::entry_params` is empty).
pub const KEYS_AI: [u16; 0] = [];
/// Escrow's own keys (P61 "Escrow: rule version 11"): maxEscrowMs,
/// escrowSettleMarginMs and escrowEndRetries. No rule version registers
/// them until the row that opens escrow lists them as its `keys_added`,
/// with `escrow::entry_params` as its entry; nor does rule set L.
pub const KEYS_ESCROW: [u16; 3] = [0x0653, 0x0655, 0x0656];

/// Whether `key` is one of escrow's keys (`KEYS_ESCROW`).
pub const fn is_escrow_key(key: u16) -> bool {
    matches!(key, 0x0653 | 0x0655 | 0x0656)
}

/// The fee sponsors' own keys (P61 "Fee sponsors: rule version 11"):
/// maxSponsorMs and sponsorFailStrikes. No rule version registers them
/// until the row that opens sponsorship lists them as its `keys_added`,
/// with `sponsor::entry_params` as its entry; nor does rule set L.
pub const KEYS_SPONSOR: [u16; 2] = [0x0651, 0x0652];

/// Whether `key` is one of the fee sponsors' keys (`KEYS_SPONSOR`).
pub const fn is_sponsor_key(key: u16) -> bool {
    matches!(key, 0x0651 | 0x0652)
}

/// heldFromRuleVersion (0x065C, uint32, [11]): held transfers' own key (P61
/// "Held transfers from addresses: rule version 11"). Its value is the row's
/// rule version; a BALANCE_TRANSFER signed for a lower one whose credit would
/// now be held fails 0x290E at step 9. A rule set that doesn't register it
/// gates nothing.
pub const HELD_FROM_RULE_VERSION: u16 = 0x065C;

/// The keys the held-transfers row registers: 3.2's four pending [L] keys,
/// pendingExpiryMs, maxPendingPerSender, maxPendingPerRecipient and
/// minPendingAmount, and its own heldFromRuleVersion. No rule version
/// registers them until the row that opens held transfers lists them as
/// its `keys_added`, with `held_transfers::entry_params_at` as its entry;
/// rule set L registers the four [L] keys, never 0x065C.
pub const KEYS_HELD: [u16; 5] = [0x060C, 0x060D, 0x060E, 0x0612, HELD_FROM_RULE_VERSION];

/// Whether `key` is held transfers' own key (0x065C): the four [L] keys of
/// `KEYS_HELD` are `is_later_key`'s already.
pub const fn is_held_key(key: u16) -> bool {
    key == HELD_FROM_RULE_VERSION
}

/// assetCreateFee (0x1005, uint128, 0 to 21e27): what ASSET_CREATE pays
/// FEE_POOL besides its fee (catalogue F.0 rule F, F.7).
pub const ASSET_CREATE_FEE: u16 = 0x1005;

/// The created assets' keys (`assets::open`): assetCreateFee. The row that
/// opens created assets registers them through its `keys_added`.
pub const KEYS_ASSETS: [u16; 1] = [ASSET_CREATE_FEE];

/// The 6529 NFT's keys (`nft::open`; catalogue F.7 and NF1.9), each
/// registered by the row that opens the NFT through its `keys_added`:
/// maxMintRecipients (1 to 16), maxRoyaltyBps (0 to 10,000, the bound on a
/// class's two resale rates together), collectionCreateFee and
/// workCreateFee (0 to 21e27, rule F's create fees), maxWorkCreators (1 to
/// 64), maxWorkClasses (1 to 255), maxSplitRecipients (1 to 32),
/// maxMintUnits (1 to 16), draftLifeMs (1 to 365 days) and maxWindowMs (1
/// hour to 3,650 days).
pub const MAX_MINT_RECIPIENTS: u16 = 0x1001;
pub const MAX_ROYALTY_BPS: u16 = 0x1002;
pub const COLLECTION_CREATE_FEE: u16 = 0x1006;
pub const MAX_WORK_CREATORS: u16 = 0x1010;
pub const MAX_WORK_CLASSES: u16 = 0x1011;
pub const MAX_SPLIT_RECIPIENTS: u16 = 0x1012;
pub const MAX_MINT_UNITS: u16 = 0x1013;
pub const DRAFT_LIFE_MS: u16 = 0x1017;
pub const WORK_CREATE_FEE: u16 = 0x1018;
pub const MAX_WINDOW_MS: u16 = 0x1019;
pub const KEYS_NFT: [u16; 10] = [
    MAX_MINT_RECIPIENTS,
    MAX_ROYALTY_BPS,
    COLLECTION_CREATE_FEE,
    MAX_WORK_CREATORS,
    MAX_WORK_CLASSES,
    MAX_SPLIT_RECIPIENTS,
    MAX_MINT_UNITS,
    DRAFT_LIFE_MS,
    WORK_CREATE_FEE,
    MAX_WINDOW_MS,
];

/// The 6529 NFT's held sends' keys (`nft_held::open`; catalogue NF1.9),
/// registered by the row that opens them through its `keys_added`:
/// maxReceiptsPerRecipient and maxReceiptsPerSender (1 to 65,535), the open
/// receipts an address may receive and send, and receiptExpiryMs (1 hour
/// to 365 days), how long a receipt waits before it goes back.
pub const MAX_RECEIPTS_PER_RECIPIENT: u16 = 0x1014;
pub const MAX_RECEIPTS_PER_SENDER: u16 = 0x1015;
pub const RECEIPT_EXPIRY_MS: u16 = 0x1016;
pub const KEYS_NFT_HELD: [u16; 3] = [MAX_RECEIPTS_PER_RECIPIENT, MAX_RECEIPTS_PER_SENDER, RECEIPT_EXPIRY_MS];

/// The 6529 NFT market's keys (`market::open`; catalogue F.7 and NF2.9),
/// each registered by the row that opens the market through its
/// `keys_added`: maxOpenOrdersPerMaker (1 to 65,535), a maker's open stored
/// orders; maxOrderMs (1 ms to 365 days), the longest an order lives from
/// the block that stores it.
pub const MAX_OPEN_ORDERS_PER_MAKER: u16 = 0x1003;
pub const MAX_ORDER_MS: u16 = 0x1004;
pub const KEYS_MARKET: [u16; 2] = [MAX_OPEN_ORDERS_PER_MAKER, MAX_ORDER_MS];

/// The pools' keys (`pools::open`; P61 "Pools", catalogue F.7), each
/// registered by the row that opens pools through its `keys_added`:
/// poolCreateFee (0 to 21e27), what POOL_CREATE pays FEE_POOL besides its
/// fee, and minLiquidity (1 to 1,000,000), the shares POOL_CREATE locks
/// for good.
pub const POOL_CREATE_FEE: u16 = 0x1007;
pub const MIN_LIQUIDITY: u16 = 0x1009;
pub const KEYS_POOLS: [u16; 2] = [POOL_CREATE_FEE, MIN_LIQUIDITY];

/// Whether `key` lies in the schedule-key row for assets, NFTs and pools
/// (0x1001-0x10FF, catalogue F.7). Only a row that lists such a key in its
/// `keys_added` registers it: rule version 1 and rule set L register none.
pub const fn is_asset_key(key: u16) -> bool {
    matches!(key, 0x1001..=0x10FF)
}

/// AUDIT_REF_MAX (0x0B6D, uint8, 6529 AI's part A): the most AuditRefs a
/// MODEL_REGISTER carries, 0 until 6529 AI's proved-class row, which brings
/// it with part D's checks. Row 20 registers the limit.
pub const AUDIT_REF_MAX: u16 = 0x0B6D;

/// The model list's own keys: none. Rule version 12 registers rule
/// version 11's keys and those its other rows add; the list adds none and
/// puts no params in the entry. 6529 AI's part A key, AUDIT_REF_MAX, stays
/// unregistered until row 20.
pub const KEYS_AI_MODELS: [u16; 0] = [];

/// Whether `key` is 6529 AI's part A key, AUDIT_REF_MAX (0x0B6D). Rule
/// set L never registers it. The paid channels' keys
/// in the same sub-block are `is_ai_channels_key`'s.
pub const fn is_ai_models_key(key: u16) -> bool {
    key == AUDIT_REF_MAX
}

/// 6529 AI's paid channels' keys (P61 "6529 AI's paid channels: rule
/// version 15", 3.2's [15]), in 6529 AI's sub-block 0x0B60 to 0x0B7F:
/// CH_MIN_DEPOSIT (uint128), the least a channel locks; CH_MAX_DEPOSIT
/// (uint128), the most; CH_MIN_LIFETIME and CH_MAX_LIFETIME (uint64, ms),
/// the shortest and longest time from a channel's opening to its end date;
/// CH_GRACE (uint64, ms), the time after the end date in which claims and
/// closes still count. 0x0B62 is not registered. Row 15, the row that
/// opens the channels, lists them in its `keys_added` (`KEYS_ROW15_ADDED`),
/// with `ai_channels::entry_params` in its entry; rule set L registers
/// none.
pub const CH_MIN_DEPOSIT: u16 = 0x0B60;
pub const CH_MAX_DEPOSIT: u16 = 0x0B61;
pub const CH_MIN_LIFETIME: u16 = 0x0B63;
pub const CH_MAX_LIFETIME: u16 = 0x0B64;
pub const CH_GRACE: u16 = 0x0B65;
pub const KEYS_AI_CHANNELS: [u16; 5] = [CH_MIN_DEPOSIT, CH_MAX_DEPOSIT, CH_MIN_LIFETIME, CH_MAX_LIFETIME, CH_GRACE];

/// Whether `key` is one of the paid channels' keys (`KEYS_AI_CHANNELS`).
pub const fn is_ai_channels_key(key: u16) -> bool {
    matches!(key, 0x0B60 | 0x0B61 | 0x0B63 | 0x0B64 | 0x0B65)
}

/// ethStart (0x1201, `EthStart`, [13]): the Ethereum input's start (P61
/// "Ethereum input: rule version 13"), the one key of its type.
pub const ETH_START: u16 = 0x1201;
pub const ETH_MIN_AGE_MS: u16 = 0x1202;
pub const ETH_KNOWN_UNTIL: u16 = 0x1203;
pub const ETH_HEADER_KEEP_MS: u16 = 0x1206;
pub const ETH_PROOF_KEEP_MS: u16 = 0x1207;
pub const MAX_ETH_STEP_BYTES: u16 = 0x1208;
pub const ETH_INPUT_FROZEN: u16 = 0x1209;
/// ethChainId (0x120E, uint64, [13]): the Ethereum chain a network reads,
/// fixed for its life.
pub const ETH_CHAIN_ID: u16 = 0x120E;
pub const ETH_GRID_BLOCKS: u16 = 0x120F;
pub const ETH_ATTEST_WINDOW: u16 = 0x1210;
pub const ETH_ATTEST_ITEMS_MAX: u16 = 0x1211;

/// Rule version 13's eleven keys, marked [13] in 3.2 (P61 "Ethereum input:
/// rule version 13"), ascending: ethStart, ethMinAgeMs, ethKnownUntil,
/// ethHeaderKeepMs, ethProofKeepMs, maxEthStepBytes, ethInputFrozen,
/// ethChainId, ethGridBlocks, ethAttestWindow and ethAttestItemsMax. The
/// row that opens the Ethereum input lists them in its `keys_added`
/// (`eth_input::open` is its definition), and its entry sets every one
/// (`eth_input::entry_params`). No rule version before it registers them,
/// nor does rule set L.
pub const KEYS_ETHIN: [u16; 11] = [
    ETH_START,
    ETH_MIN_AGE_MS,
    ETH_KNOWN_UNTIL,
    ETH_HEADER_KEEP_MS,
    ETH_PROOF_KEEP_MS,
    MAX_ETH_STEP_BYTES,
    ETH_INPUT_FROZEN,
    ETH_CHAIN_ID,
    ETH_GRID_BLOCKS,
    ETH_ATTEST_WINDOW,
    ETH_ATTEST_ITEMS_MAX,
];

/// maxEthLines (0x120A, uint16, [18]): the lines a network can ever list
/// (P61 1.24, "Listed contracts on the Ethereum input"). Rule
/// version 18's entry sets it to 32, and 3.2 holds it there; no rule set
/// before it holds a value, so it is also the section's switch
/// (`Rules::eth_lines`).
pub const MAX_ETH_LINES: u16 = 0x120A;
/// ethLineProofMs (0x120B, uint64, [18]): the most a head can be older
/// than the block whose proof makes a line live or marks it.
pub const ETH_LINE_PROOF_MS: u16 = 0x120B;
/// ethLine.<i> is key `0x1220 + i`, i from 1 to 32 (`Ce::EthLine`).
pub const ETH_LINE_BASE: u16 = 0x1220;
/// The lines' most: maxEthLines' only value.
pub const ETH_LINES: u16 = 32;

/// Rule version 18's keys of the listed contracts, marked [18] in 3.2,
/// ascending: maxEthLines, ethLineProofMs and ethLine.1 to ethLine.32. The
/// row that opens the section lists them in its `keys_added`; its entry
/// sets every one (`eth_lines::entry_params`) and also sets rule version
/// 13's ethAttestWindow to 1.
pub const KEYS_ETHLINES: [u16; 34] = {
    let mut k = [0u16; 34];
    k[0] = MAX_ETH_LINES;
    k[1] = ETH_LINE_PROOF_MS;
    let mut i = 0;
    while i < 32 {
        k[2 + i] = ETH_LINE_BASE + 1 + i as u16;
        i += 1;
    }
    k
};

/// ethLine.<i>'s line, for a key of that range.
pub const fn eth_line_of_key(key: u16) -> Option<u16> {
    if key > ETH_LINE_BASE && key <= ETH_LINE_BASE + ETH_LINES {
        Some(key - ETH_LINE_BASE)
    } else {
        None
    }
}

/// outboxValueRegister (0x0F45, uint16, [18]): the line of the closed
/// register a new bridge line takes; 0 until a release lists it (P61
/// 1.25, "Outbox").
pub const OUTBOX_VALUE_REGISTER: u16 = 0x0F45;
/// outboxEndTries (0x0F48, uint8, [18]): the prepaid checks of a value
/// entry's automatic end; 0 for none.
pub const OUTBOX_END_TRIES: u16 = 0x0F48;

/// Rule version 18's keys of the outbox, ascending.
pub const KEYS_OUTBOX: [u16; 2] = [OUTBOX_VALUE_REGISTER, OUTBOX_END_TRIES];

/// The decision export's and the delivery jobs' keys, [18] (P61 1.31,
/// "Decision export and delivery jobs", "The keys"): outboxWindowMinSec
/// and outboxWindowMaxSec (an exported entry's shortest and longest
/// window), outboxNoticeMaxSec (its longest notice), outboxOpenRegister
/// (the open register's line, 0 until a release lists it),
/// exportClaimWindowMs (how long an earned bounty waits for its claim),
/// deliveryOpen (0 stops new exports and new jobs) and exportNoticeMinSec
/// (an exported result's shortest notice). Rule keys, never value keys.
pub const OUTBOX_WINDOW_MIN_SEC: u16 = 0x0F40;
pub const OUTBOX_WINDOW_MAX_SEC: u16 = 0x0F41;
pub const OUTBOX_NOTICE_MAX_SEC: u16 = 0x0F42;
pub const OUTBOX_OPEN_REGISTER: u16 = 0x0F46;
pub const EXPORT_CLAIM_WINDOW_MS: u16 = 0x0F49;
pub const DELIVERY_OPEN: u16 = 0x0F4A;
pub const EXPORT_NOTICE_MIN_SEC: u16 = 0x0F4B;

/// Rule version 18's keys of the decision export and the delivery jobs,
/// ascending. Row 18 registers them (`KEYS_ROW18_ADDED`).
pub const KEYS_DELIVERY: [u16; 7] = [
    OUTBOX_WINDOW_MIN_SEC,
    OUTBOX_WINDOW_MAX_SEC,
    OUTBOX_NOTICE_MAX_SEC,
    OUTBOX_OPEN_REGISTER,
    EXPORT_CLAIM_WINDOW_MS,
    DELIVERY_OPEN,
    EXPORT_NOTICE_MIN_SEC,
];

/// bridgeWindowSec (0x0F20), maxBridgeLines (0x0F21), maxLineContracts
/// (0x0F22) and bridgeMinDivisor (0x0F26), [18] (P61 1.26, "Bridge").
pub const BRIDGE_WINDOW_SEC: u16 = 0x0F20;
pub const MAX_BRIDGE_LINES: u16 = 0x0F21;
pub const MAX_LINE_CONTRACTS: u16 = 0x0F22;
pub const BRIDGE_MIN_DIVISOR: u16 = 0x0F26;
/// bridgeLine.<i> is key `0x0F60 + i` and bridgeLineContracts.<i> key
/// `0x0F70 + i`, i from 1 to 8.
pub const BRIDGE_LINE_BASE: u16 = 0x0F60;
pub const BRIDGE_CONTRACTS_BASE: u16 = 0x0F70;
/// The bridge lines' most, the record's bound.
pub const BRIDGE_LINES: u16 = 8;

/// Rule version 18's keys of the bridge, ascending: the four values, then
/// bridgeLine.1 to .8 and bridgeLineContracts.1 to .8.
pub const KEYS_BRIDGE: [u16; 20] = {
    let mut k = [0u16; 20];
    k[0] = BRIDGE_WINDOW_SEC;
    k[1] = MAX_BRIDGE_LINES;
    k[2] = MAX_LINE_CONTRACTS;
    k[3] = BRIDGE_MIN_DIVISOR;
    let mut i = 0;
    while i < 8 {
        k[4 + i] = BRIDGE_LINE_BASE + 1 + i as u16;
        k[12 + i] = BRIDGE_CONTRACTS_BASE + 1 + i as u16;
        i += 1;
    }
    k
};

/// bridgeLine.<i>'s line, for a key of that range.
pub const fn bridge_line_of_key(key: u16) -> Option<u16> {
    if key > BRIDGE_LINE_BASE && key <= BRIDGE_LINE_BASE + BRIDGE_LINES {
        Some(key - BRIDGE_LINE_BASE)
    } else {
        None
    }
}

/// bridgeLineContracts.<i>'s line, for a key of that range.
pub const fn bridge_contracts_of_key(key: u16) -> Option<u16> {
    if key > BRIDGE_CONTRACTS_BASE && key <= BRIDGE_CONTRACTS_BASE + BRIDGE_LINES {
        Some(key - BRIDGE_CONTRACTS_BASE)
    } else {
        None
    }
}

/// The wallet rules' key (rule version 9, proposed, DESIGN B4): everydayReserve
/// (0x0690, uint128), what a policy wallet keeps after a counted charge and
/// after an EVERYDAY payment and its maxFee. No rule version before the row
/// that opens `wallet_rules::open` registers it, nor does rule set L; that
/// row takes it in its `keys_added`, and its entry sets it
/// (`wallet_rules::entry_params`).
pub const KEYS_WALLET_RULES: [u16; 1] = [0x0690];

/// Whether `key` is the wallet rules' own key (`KEYS_WALLET_RULES`).
pub const fn is_wallet_rules_key(key: u16) -> bool {
    key == 0x0690
}

/// walletCosignFromRuleVersion (0x0694, uint32, [17]): co-signing through a
/// wallet's own rules' key (P61 "Co-signing through a wallet's own rules:
/// rule version 17"). Its value is the row's rule version: a transaction of
/// a shared account or of an identity with a policy, signed for a lower
/// one, in which a member wallet with rules takes part fails 0x0205 at step
/// 9 (`cosign`). A rule set that doesn't register it runs none of that
/// section.
pub const WALLET_COSIGN_FROM_RULE_VERSION: u16 = 0x0694;

/// The keys the co-signing row registers: walletCosignFromRuleVersion
/// alone. No rule version registers it until the row that calls
/// `cosign::open` lists it as its `keys_added`, with
/// `cosign::entry_params_at` as its entry; rule set L never does.
pub const KEYS_COSIGN: [u16; 1] = [WALLET_COSIGN_FROM_RULE_VERSION];

/// Whether `key` is the co-signing row's own key (`KEYS_COSIGN`).
pub const fn is_cosign_key(key: u16) -> bool {
    key == WALLET_COSIGN_FROM_RULE_VERSION
}

/// ethApprovalLifetimeMs (0x0639, uint64, [18]): how long a proven
/// approval's record lives, from 604,800,000 (a week) to 2,592,000,000 (30
/// days) (P61 "6529 Approvals v2 on Ethereum: rule version 18").
pub const ETH_APPROVAL_LIFETIME_MS: u16 = 0x0639;

/// approvalsContract (0x063A, address, [18]): the approvals contract on the
/// Ethereum chain ethChainId names. Zero closes keyType 3 and
/// APPROVAL_PROVE: the gate.
pub const APPROVALS_CONTRACT: u16 = 0x063A;

/// approvalFactsUntil (0x063B, uint64, [18]): seconds; an approval counts
/// only when the header it is proven at is before it, the end of the
/// Ethereum forks reviewed for the caller rule.
pub const APPROVAL_FACTS_UNTIL: u16 = 0x063B;

/// The keys the approvals row registers, ascending. No rule version
/// registers them until the row that calls `approvals::open` lists them as
/// its `keys_added`, with `approvals::entry_params` as its entry; rule set
/// L never does.
pub const KEYS_APPROVALS: [u16; 3] = [ETH_APPROVAL_LIFETIME_MS, APPROVALS_CONTRACT, APPROVAL_FACTS_UNTIL];

/// Whether `key` is one of the approvals row's own keys (`KEYS_APPROVALS`).
pub const fn is_approvals_key(key: u16) -> bool {
    matches!(key, ETH_APPROVAL_LIFETIME_MS | APPROVALS_CONTRACT | APPROVAL_FACTS_UNTIL)
}

/// networkSlowNum and networkSlowDen (0x0643 and 0x0644, uint16 each, [19]):
/// the share of the required weight a NETWORK vote passes on once
/// networkDelayMs has run from `queuedMs`, from 1/2 to 2/3 (P61 "The
/// network account and the Main Stage").
pub const NETWORK_SLOW_NUM: u16 = 0x0643;
pub const NETWORK_SLOW_DEN: u16 = 0x0644;

/// networkDelayMs (0x0645, uint64, [19]): the slow path's wait, at least 7
/// days and less than maxProposalMs.
pub const NETWORK_DELAY_MS: u16 = 0x0645;

/// networkProposeBps (0x0646, uint16, [19]): the active weight a NETWORK
/// proposer's roster entries hold, in basis points of W - F, from 1 to
/// 1,000.
pub const NETWORK_PROPOSE_BPS: u16 = 0x0646;

/// The keys the network account's row registers, ascending. No rule version
/// registers them until the row that calls `network::open` lists them as its
/// `keys_added`, with `network::entry_params` as its entry; rule set L never
/// does.
pub const KEYS_NETWORK: [u16; 4] = [NETWORK_SLOW_NUM, NETWORK_SLOW_DEN, NETWORK_DELAY_MS, NETWORK_PROPOSE_BPS];

/// The shared accounts and identity policies row's keys (P61 1.9, 3.2's [L]
/// keys of policies): recoveryDelayMs, maxSharedMembers, policyDelayMs and
/// policyFeePerDay, ascending. Rule set L registers them; no row of
/// `versions::FIRST_CHAIN` does yet. The row that opens
/// `multisig::open` takes them as its `keys_added`, and its entry sets
/// them (`multisig::entry_params`).
pub const KEYS_MULTISIG: [u16; 4] = [0x0611, 0x0614, 0x0615, 0x0650];

/// Whether `key` is one of the shared accounts and identity policies row's
/// keys (`KEYS_MULTISIG`). Each is an [L] key too (`is_later_key`).
pub const fn is_multisig_key(key: u16) -> bool {
    matches!(key, 0x0611 | 0x0614 | 0x0615 | 0x0650)
}

/// seniorDays (0x0618, uint8, [L]): a wallet bound this many TDH days is
/// senior (5.7). The identity control row registers it.
pub const SENIOR_DAYS: u16 = 0x0618;

/// memberChangeDelayMs (0x061E, uint64, [control]): how long a control
/// change signed by fewer than half of an identity's senior wallets waits,
/// and a one-wallet join's probation (the identity control rule).
pub const MEMBER_CHANGE_DELAY_MS: u16 = 0x061E;

/// The identity control row's keys (the identity control rule): seniorDays,
/// an [L] key no row registered before, and memberChangeDelayMs, its own,
/// ascending. No row of `versions::FIRST_CHAIN` registers them yet; the row
/// that calls `control::open` takes them as its `keys_added`, and its entry
/// sets them (`control::entry_params`).
pub const KEYS_CONTROL: [u16; 2] = [SENIOR_DAYS, MEMBER_CHANGE_DELAY_MS];

/// Whether `key` is the identity control row's own key, one no other row and
/// not rule set L registers: memberChangeDelayMs.
pub const fn is_control_key(key: u16) -> bool {
    key == MEMBER_CHANGE_DELAY_MS
}

/// The proposals row's keys (P61 1.12, 3.2's [L] keys of proposal mode):
/// maxProposalMs, maxOpenProposals and maxRepReads, ascending. Rule set L
/// registers them; row 10, which opens `proposals::open`, takes them in its
/// `keys_added` (`KEYS_ROW10`), and its entry sets them
/// (`proposals::entry_params`).
pub const KEYS_PROPOSALS: [u16; 3] = [0x0616, 0x0617, 0x0640];

/// Whether `key` is one of the proposals row's keys (`KEYS_PROPOSALS`).
/// Each is an [L] key too (`is_later_key`).
pub const fn is_proposals_key(key: u16) -> bool {
    matches!(key, 0x0616 | 0x0617 | 0x0640)
}

/// Row 9's keys (`versions::FIRST_CHAIN`): the shared accounts row's
/// (`KEYS_MULTISIG`) and the wallet rules' (`KEYS_WALLET_RULES`),
/// ascending, as its entry sets them.
pub const KEYS_ROW9: [u16; 5] = [0x0611, 0x0614, 0x0615, 0x0650, 0x0690];

/// Row 10's keys (`versions::FIRST_CHAIN`, 3.2): the [L] keys of proposal
/// mode (`KEYS_PROPOSALS`, 1.36) and of the identity merges
/// (`KEYS_MERGES`, 1.32), and the pTDH row's seven marked [10]
/// (`KEYS_PTDH`, 1.38), ascending. Its entry sets these eleven, and
/// importRecordsPerBlock and maxVotesPerVoter, which earlier rows
/// registered (`versions::row10_params`). The AI row, the profile
/// statements and the identity extras add none.
pub const KEYS_ROW10: [u16; 11] =
    [0x0616, 0x0617, 0x061A, 0x0640, 0x0680, 0x0681, 0x0682, 0x0683, 0x0684, 0x0685, 0x0686];
/// Row 11's keys, the ones the row registers first that are no [L] key
/// (3.2's [11] keys): memberChangeDelayMs (0x061E), the fee sponsors'
/// maxSponsorMs and sponsorFailStrikes (0x0651, 0x0652), escrow's
/// maxEscrowMs, escrowSettleMarginMs and escrowEndRetries (0x0653, 0x0655,
/// 0x0656) and heldFromRuleVersion (0x065C), ascending. Where a rule set
/// holds one, its `maxTxWork` floor is rule version 11's
/// (`Rules::row11_max_tx_work_rule`) and its `stateRuPerByte` at most 51
/// (`Rules::row11_state_ru_rule`). Never an [L] key: rule set L holds those
/// at every rule version. The reference keys these rules on the rule
/// version (`waves.max_tx_work_floor`); the two agree while row 11 is the
/// first to register these keys and every later row keeps one.
pub const KEYS_ROW11: [u16; 7] = [0x061E, 0x0651, 0x0652, 0x0653, 0x0655, 0x0656, 0x065C];

/// Every key row 11 registers first (`versions::FIRST_CHAIN`, 3.2), its
/// `keys_added`: held transfers' four pending [L] keys and seniorDays, an
/// [L] key no row registered before (`KEYS_HELD`, `KEYS_CONTROL`), and the
/// seven of `KEYS_ROW11`, ascending. Its entry sets them
/// (`versions::row11_params`).
pub const KEYS_ROW11_ADDED: [u16; 12] =
    [0x060C, 0x060D, 0x060E, 0x0612, 0x0618, 0x061E, 0x0651, 0x0652, 0x0653, 0x0655, 0x0656, 0x065C];

/// Every key row 12 registers first (`versions::FIRST_CHAIN`, 3.2), its
/// `keys_added`: created assets' (`KEYS_ASSETS`), the 6529 NFT's
/// (`KEYS_NFT`) and its held sends' (`KEYS_NFT_HELD`), fourteen keys of the
/// row for assets, NFTs and pools (`is_asset_key`), ascending. The seat, the
/// model list, the wait cap and the take-back register none. Its entry sets
/// them (`versions::row12_params`).
pub const KEYS_ROW12_ADDED: [u16; 14] = [
    MAX_MINT_RECIPIENTS,
    MAX_ROYALTY_BPS,
    ASSET_CREATE_FEE,
    COLLECTION_CREATE_FEE,
    MAX_WORK_CREATORS,
    MAX_WORK_CLASSES,
    MAX_SPLIT_RECIPIENTS,
    MAX_MINT_UNITS,
    MAX_RECEIPTS_PER_RECIPIENT,
    MAX_RECEIPTS_PER_SENDER,
    RECEIPT_EXPIRY_MS,
    DRAFT_LIFE_MS,
    WORK_CREATE_FEE,
    MAX_WINDOW_MS,
];

/// Every key row 13 registers first (`versions::FIRST_CHAIN`, 3.2), its
/// `keys_added`, ascending: the handle corrections' handleFixFileHash
/// (`handle_fix::KEYS`) and the Ethereum input's eleven (`KEYS_ETHIN`).
/// The bounded settle start, the shared cancel rule and the helper rule
/// register none. Its entry sets each (`versions::row13_params`).
pub const KEYS_ROW13_ADDED: [u16; 12] = [
    HANDLE_FIX_FILE_HASH,
    ETH_START,
    ETH_MIN_AGE_MS,
    ETH_KNOWN_UNTIL,
    ETH_HEADER_KEEP_MS,
    ETH_PROOF_KEEP_MS,
    MAX_ETH_STEP_BYTES,
    ETH_INPUT_FROZEN,
    ETH_CHAIN_ID,
    ETH_GRID_BLOCKS,
    ETH_ATTEST_WINDOW,
    ETH_ATTEST_ITEMS_MAX,
];

/// Every key row 14 registers first (`versions::FIRST_CHAIN`, 3.2), its
/// `keys_added`: the 6529 NFT market's (`KEYS_MARKET`). The seat count
/// registers none. Its entry sets them (`versions::row14_params`).
pub const KEYS_ROW14_ADDED: [u16; 2] = KEYS_MARKET;

/// Every key row 15 registers first (`versions::FIRST_CHAIN`, 3.2), its
/// `keys_added`, ascending: proposal actions' gate key
/// (`proposal_actions::KEYS`, proposalFormsFromRuleVersion) and 6529 AI's
/// paid channels' five (`ai_channels::KEYS`, `KEYS_AI_CHANNELS`). Its entry
/// sets them (`versions::row15_params`).
pub const KEYS_ROW15_ADDED: [u16; 6] =
    [PROPOSAL_FORMS_FROM_RULE_VERSION, CH_MIN_DEPOSIT, CH_MAX_DEPOSIT, CH_MIN_LIFETIME, CH_MAX_LIFETIME, CH_GRACE];

/// Every key row 17 registers first (`versions::FIRST_CHAIN`, 3.2), its
/// `keys_added`, ascending: delayed large payments' three, 3.2's [16]
/// holdWindowFactor, holdDelayMs and holdLifeMs (`holds::KEYS_HOLDS`),
/// and co-signing's walletCosignFromRuleVersion, 3.2's [17]
/// (`KEYS_COSIGN`). The champions register none. Its entry sets them
/// (`versions::row17_params`).
pub const KEYS_ROW17_ADDED: [u16; 4] =
    [crate::holds::KEYS_HOLDS[0], crate::holds::KEYS_HOLDS[1], crate::holds::KEYS_HOLDS[2], KEYS_COSIGN[0]];

/// Every key row 18 registers first (`versions::FIRST_CHAIN`, 3.2's [18]),
/// its `keys_added`, ascending: the approvals' three (`KEYS_APPROVALS`);
/// the bridge's four values (`KEYS_BRIDGE`); the decision export's and the
/// delivery jobs' seven (`KEYS_DELIVERY`) and the outbox's two
/// (`KEYS_OUTBOX`), which interleave; the bridge's lines and their
/// contracts, sixteen; and the listed contracts' 34 (`KEYS_ETHLINES`). The
/// other families of the row register none. Its entry sets them
/// (`versions::row18_params`).
pub const KEYS_ROW18_ADDED: [u16; 66] = {
    let head = [
        ETH_APPROVAL_LIFETIME_MS,
        APPROVALS_CONTRACT,
        APPROVAL_FACTS_UNTIL,
        BRIDGE_WINDOW_SEC,
        MAX_BRIDGE_LINES,
        MAX_LINE_CONTRACTS,
        BRIDGE_MIN_DIVISOR,
        OUTBOX_WINDOW_MIN_SEC,
        OUTBOX_WINDOW_MAX_SEC,
        OUTBOX_NOTICE_MAX_SEC,
        OUTBOX_VALUE_REGISTER,
        OUTBOX_OPEN_REGISTER,
        OUTBOX_END_TRIES,
        EXPORT_CLAIM_WINDOW_MS,
        DELIVERY_OPEN,
        EXPORT_NOTICE_MIN_SEC,
    ];
    let mut k = [0u16; 66];
    let mut i = 0;
    while i < 16 {
        k[i] = head[i];
        i += 1;
    }
    let mut j = 0;
    while j < 16 {
        k[16 + j] = KEYS_BRIDGE[4 + j];
        j += 1;
    }
    let mut e = 0;
    while e < 34 {
        k[32 + e] = KEYS_ETHLINES[e];
        e += 1;
    }
    k
};

/// maxWalletsPerIdentity (0x0613, uint8, [L]): the identities feature's key.
/// A rule set whose rule version registers it has identities
/// (`Rules::identities`).
pub const MAX_WALLETS_PER_IDENTITY: u16 = 0x0613;

/// Whether `key` is one of 3.2's 22 [L] keys (0x0605-0x060E, 0x0611-0x061A,
/// 0x0640, 0x0650): the parameters of the operations rule version 1 does
/// not accept (sessions, ratings, handles, pending credits, identities,
/// policies, proposals). The later rule versions that open those
/// operations register them; rule version 1 does not, and rule set L does.
pub const fn is_later_key(key: u16) -> bool {
    matches!(key, 0x0605..=0x060E | 0x0611..=0x061A | 0x0640 | 0x0650)
}

/// A key's name and type: rule version 1's table, and 3.2's `0x0710 + id`
/// for a fee resource of any id. `None` for any other key.
pub fn key_name_type(key: u16) -> Option<(String, Ce)> {
    if let Some(&(_, name, ce)) = INTEGER_KEYS.iter().find(|k| k.0 == key) {
        return Some((name.into(), ce));
    }
    if key == FEES_VEST {
        return Some(("feesVest".into(), Ce::Bool));
    }
    if key == INCIDENT_LADDER {
        return Some(("incidentLadder".into(), Ce::IncidentLadder));
    }
    if key == CURRENCY_ASSET {
        return Some(("currencyAsset".into(), Ce::Bytes32));
    }
    if key == IMPORT_FILE_HASH {
        return Some(("importFileHash".into(), Ce::Bytes32));
    }
    if key == WAVES_IMPORT_FILE_HASH {
        return Some(("wavesImportFileHash".into(), Ce::Bytes32));
    }
    if key == HANDLE_FIX_FILE_HASH {
        return Some(("handleFixFileHash".into(), Ce::Bytes32));
    }
    if key == ETH_START {
        return Some(("ethStart".into(), Ce::EthStart));
    }
    if let Some(i) = nft_bridge::index(key) {
        return Some((format!("nftBridge.{}", i + 1), Ce::NftBridge));
    }
    if let Some(i) = eth_line_of_key(key) {
        return Some((format!("ethLine.{i}"), Ce::EthLine));
    }
    if let Some(i) = bridge_line_of_key(key) {
        return Some((format!("bridgeLine.{i}"), Ce::BridgeLine));
    }
    if let Some(i) = bridge_contracts_of_key(key) {
        return Some((format!("bridgeLineContracts.{i}"), Ce::BridgeContracts));
    }
    if key == APPROVALS_CONTRACT {
        return Some(("approvalsContract".into(), Ce::Address));
    }
    if (SECTION_CAP_BASE + 1..=SECTION_CAP_BASE + SECTIONS as u16).contains(&key) {
        return Some((format!("sectionCap.{}", key - SECTION_CAP_BASE), Ce::SectionCap));
    }
    if (FEE_RESOURCE_BASE + 1..=FEE_RESOURCE_BASE + u16::from(MAX_FEE_RESOURCE_ID)).contains(&key) {
        return Some((format!("feeResource.{}", key - FEE_RESOURCE_BASE), Ce::FeeResource));
    }
    None
}

/// A key's type, as `key_name_type` gives it, without making its name.
pub fn key_type(key: u16) -> Option<Ce> {
    if let Some(&(_, _, ce)) = INTEGER_KEYS.iter().find(|k| k.0 == key) {
        return Some(ce);
    }
    match key {
        FEES_VEST => Some(Ce::Bool),
        INCIDENT_LADDER => Some(Ce::IncidentLadder),
        CURRENCY_ASSET | IMPORT_FILE_HASH | WAVES_IMPORT_FILE_HASH | HANDLE_FIX_FILE_HASH => Some(Ce::Bytes32),
        ETH_START => Some(Ce::EthStart),
        APPROVALS_CONTRACT => Some(Ce::Address),
        _ if nft_bridge::index(key).is_some() => Some(Ce::NftBridge),
        _ if eth_line_of_key(key).is_some() => Some(Ce::EthLine),
        _ if bridge_line_of_key(key).is_some() => Some(Ce::BridgeLine),
        _ if bridge_contracts_of_key(key).is_some() => Some(Ce::BridgeContracts),
        _ if (SECTION_CAP_BASE + 1..=SECTION_CAP_BASE + SECTIONS as u16).contains(&key) => Some(Ce::SectionCap),
        _ if (FEE_RESOURCE_BASE + 1..=FEE_RESOURCE_BASE + u16::from(MAX_FEE_RESOURCE_ID)).contains(&key) => {
            Some(Ce::FeeResource)
        }
        _ => None,
    }
}

/// Whether `rule_version` registers `key`.
pub fn is_registered(rule_version: u32, key: u16) -> bool {
    registered_keys(rule_version).binary_search(&key).is_ok()
}

/// The keys a rule version registers, ascending, from the first chain's
/// table (`versions::FIRST_CHAIN`): rule version 1's 81, the same for rule
/// version 2, those and `KEYS_V3` for rule version 3, those and `KEYS_V4`
/// for rule version 4, those and `KEYS_V5` for rule version 5 and the
/// switch after it, rule version 6, and none for a version this crate
/// does not know.
pub fn registered(rule_version: u32) -> Vec<u16> {
    registered_keys(rule_version).to_vec()
}

/// Whether this crate knows `rule_version` (the reference's REGISTERED):
/// each row of `versions::FIRST_CHAIN`, rule version 1; rule version 2, 8.1's
/// join rules on the first chain and the switch in the vectors
/// (`rules::JOIN_RULE_VERSION`, `rules::SWITCH_RULE_VERSION`, 3.6); rule
/// version 3, 8.2's proposer and 7.4's linear vesting
/// (`rules::LIVENESS_RULE_VERSION`); rule version 4, 8.2's backup maker
/// (`rules::BACKUP_RULE_VERSION`); rule version 5, TDH agreement on the
/// chain (`rules::TDH_AGREE_RULE_VERSION`); and the first chain's switch
/// after the last row (`rules::FIRST_CHAIN_SWITCH_RULE_VERSION`, 6). Every
/// version from 1 to the switch's is one of these, so the range is the
/// set; a row added before the switch moves the switch's number with it.
pub const fn is_known_version(rule_version: u32) -> bool {
    1 <= rule_version && rule_version <= FIRST_CHAIN_SWITCH_RULE_VERSION
}

/// `registered` without a copy, each list made once from the table
/// (`versions::FIRST_CHAIN`): rule version 1's keys, every key of 3.2's
/// table but the 22 [L] keys (`is_later_key`) and the keys a later row adds
/// (`KEYS_V3`, `KEYS_V4`, `KEYS_V5`) or no row adds yet
/// (`KEYS_NOT_OPENED`); each later row's, the row
/// before's and its own
/// `keys_added`; the switch's, the last row's (the reference's
/// REGISTERED).
pub fn registered_keys(rule_version: u32) -> &'static [u16] {
    static REGISTRY: std::sync::OnceLock<Vec<Vec<u16>>> = std::sync::OnceLock::new();
    if !is_known_version(rule_version) {
        return &[];
    }
    let registry = REGISTRY.get_or_init(|| {
        let rows = &crate::versions::FIRST_CHAIN;
        let later: std::collections::BTreeSet<u16> =
            rows.iter().skip(1).flat_map(|r| r.keys_added.iter().copied()).chain(KEYS_NOT_OPENED).collect();
        // Escrow's, the fee sponsors', held transfers', the handle
        // corrections', delayed large payments', the co-signing row's and the
        // approvals row's own keys wait for the rows that open them
        // (`KEYS_ESCROW`, `KEYS_SPONSOR`, `KEYS_HELD`, `handle_fix::KEYS`,
        // `holds::KEYS_HOLDS`, `KEYS_COSIGN`, `KEYS_APPROVALS`), as do rule
        // version 18's listed contracts', outbox's and bridge's
        // (`KEYS_ETHLINES`, `KEYS_OUTBOX`, `KEYS_BRIDGE`) and its decision
        // export's and delivery jobs' (`KEYS_DELIVERY`), which row 18
        // registers (`KEYS_ROW18_ADDED`).
        // The network account adds KEYS_NETWORK at rule version 19.
        let mut keys: Vec<u16> = keys_all()
            .into_iter()
            .filter(|k| {
                !is_later_key(*k)
                    && !later.contains(k)
                    && !is_escrow_key(*k)
                    && !is_sponsor_key(*k)
                    && !is_held_key(*k)
                    && !matches!(*k, 0x0654 | 0x0803 | 0x0804 | 0x0b6f)
                    && !is_asset_key(*k)
                    && !is_handle_fix_key(*k)
                    && !crate::holds::is_holds_key(*k)
                    && !is_cosign_key(*k)
                    && !is_approvals_key(*k)
                    && !KEYS_ETHLINES.contains(k)
                    && !KEYS_OUTBOX.contains(k)
                    && !KEYS_BRIDGE.contains(k)
                    && !KEYS_DELIVERY.contains(k)
                    && !KEYS_NETWORK.contains(k)
            })
            .collect();
        let mut out = Vec::with_capacity(rows.len() + 1);
        for row in rows.iter() {
            keys.extend(row.keys_added.iter().copied());
            keys.sort_unstable();
            keys.dedup();
            out.push(keys.clone());
        }
        // The switch: the last row's keys (3.6).
        out.push(keys);
        out
    });
    &registry[(rule_version - 1) as usize]
}

/// The keys rule set L registers under a rule version (CHAIN-SPEC appendix
/// A), ascending: rule version 1's and the 22 [L] keys, 103 in all, never
/// `KEYS_V3`, `KEYS_V4` or `KEYS_V5`, nor the Ethereum input's
/// (`KEYS_ETHIN`). Rule set L exists only in the vectors: its
/// transactions carry
/// rule version 1, and it accepts every operation of 1.3's [L] table
/// (`Rules::with_later_ops`). It knows rule versions 1 to 3, grantJoin's
/// switch being 3 (`rules::GRANT_JOIN_SWITCH_RULE_VERSION`, the
/// reference's REGISTERED_L), each registering the same. None for any
/// other version.
pub fn registered_keys_l(rule_version: u32) -> &'static [u16] {
    static L: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    if !(1..=GRANT_JOIN_SWITCH_RULE_VERSION).contains(&rule_version) {
        return &[];
    }
    L.get_or_init(|| {
        keys_all()
            .into_iter()
            .filter(|k| {
                !is_v3_key(*k)
                    && !is_v4_key(*k)
                    && !is_v5_key(*k)
                    && !is_v6_key(*k)
                    && !is_v7_key(*k)
                    && !is_ptdh_key(*k)
                    && !is_escrow_key(*k)
                    && !is_sponsor_key(*k)
                    && !is_held_key(*k)
                    && !matches!(*k, 0x0654 | 0x0803 | 0x0804 | 0x0b6f)
                    && !is_asset_key(*k)
                    && !KEYS_ETHIN.contains(k)
                    && !KEYS_ETHLINES.contains(k)
                    && !KEYS_OUTBOX.contains(k)
                    && !KEYS_BRIDGE.contains(k)
                    && !KEYS_DELIVERY.contains(k)
                    && !is_handles_key(*k)
                    && *k != HANDLE_MIN_LEVEL
                    && !is_ai_models_key(*k)
                    && !is_wallet_rules_key(*k)
                    && !is_control_key(*k)
                    && !is_handle_fix_key(*k)
                    && !is_proposal_actions_key(*k)
                    && !is_ai_channels_key(*k)
                    && !crate::holds::is_holds_key(*k)
                    && !is_cosign_key(*k)
                    && !is_approvals_key(*k)
                    && !KEYS_NETWORK.contains(k)
                    && !crate::versions::JOINT_KEYS.contains(k)
                    && !crate::versions::ACTION_KEYS.contains(k)
            })
            .collect()
    })
}

/// The rule version the reference's linearVesting logs give their switch
/// (`vectors_linear._log_sched`, `_registry(switch=True)`): 4, a parameter
/// of those logs alone. The first chain's switch is
/// `rules::FIRST_CHAIN_SWITCH_RULE_VERSION`, the version after the table's
/// last row; the logs keep 4.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) const LOG_SWITCH_RULE_VERSION: u32 = 4;

/// A test schedule's rule set L (`Rules::with_later_ops_logs`), the
/// reference's linearVesting logs' `_registry(switch)`: rule set L's keys
/// at rule versions 1 and 2; those and the keys of `KEYS_V3` that `logs`'
/// bits 0 and 1 name (proposerWindowEpochs, vestRule) at rule version 3;
/// at the logs' switch, rule version 4 (`LOG_SWITCH_RULE_VERSION`), the
/// same when bit 2, the switch, is set, else none; none at any other. Each
/// list made once.
#[cfg(any(test, feature = "test-clock"))]
fn registered_keys_l_logs(rule_version: u32, logs: u8) -> &'static [u16] {
    static LOGS: [std::sync::OnceLock<Vec<u16>>; 4] = [
        std::sync::OnceLock::new(),
        std::sync::OnceLock::new(),
        std::sync::OnceLock::new(),
        std::sync::OnceLock::new(),
    ];
    let switch = logs & 0b100 != 0;
    let keys = logs & 0b11;
    match rule_version {
        1 | 2 => return registered_keys_l(rule_version),
        crate::rules::LIVENESS_RULE_VERSION => {}
        LOG_SWITCH_RULE_VERSION if switch => {}
        _ => return &[],
    }
    LOGS[usize::from(keys)].get_or_init(|| {
        let mut out = registered_keys_l(1).to_vec();
        out.extend(KEYS_V3.iter().enumerate().filter(|(i, _)| keys >> i & 1 == 1).map(|(_, k)| *k));
        out.sort_unstable();
        out
    })
}

/// Rule version 7's keys and the handle limits' (`KEYS_HANDLES`),
/// ascending: the registry of the handle limits over row 7
/// (`Rules::handles_preview`), as P61's rv8 vectors run them. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn registered_keys_handles_over_row_7() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut k: Vec<u16> = registered_keys(7).iter().copied().chain(KEYS_HANDLES).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Rule version 7's keys and the pTDH row's (`KEYS_PTDH`), ascending: the
/// registry of P65's own rule set (`Rules::ptdh_over_row_7`), as P65's
/// vectors run it, with no other row's keys. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn registered_keys_ptdh_over_row_7() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut k: Vec<u16> = registered_keys(7).iter().copied().chain(KEYS_PTDH).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Row 9's keys and the model list's (`KEYS_AI_MODELS`), ascending: the
/// registry of the model list's rule set for its tests
/// (`Rules::ai_models_preview`, over the AI row's over row 9) at any rule
/// version, as the rule version that opens the list registers them over
/// the ones before. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn registered_keys_ai_models_preview() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut k: Vec<u16> = registered_keys(9).iter().copied().chain(KEYS_AI_MODELS).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Row 15's keys and the paid channels' (`KEYS_AI_CHANNELS`), which row 15
/// registers, ascending: the registry of the channels' preview
/// (`Rules::ai_channels_preview`, through rule version 15) at any rule
/// version. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn registered_keys_ai_channels_preview() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let last = crate::ai_channels::RULE_VERSION;
        let mut k: Vec<u16> = registered_keys(last).iter().copied().chain(KEYS_AI_CHANNELS).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Row 17's keys and the outbox's (`KEYS_OUTBOX`), which row 18 registers
/// with others, ascending: the registry of the outbox's preview
/// (`Rules::outbox_preview`) at any rule version. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn registered_keys_outbox_preview() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let row = crate::decisions_export::RULE_VERSION - 1;
        let mut k: Vec<u16> = registered_keys(row).iter().copied().chain(KEYS_OUTBOX).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Row 17's keys and the pools' (`KEYS_POOLS`), which no row registers
/// yet, ascending: the registry of the pools' preview
/// (`Rules::pools_preview`) at any rule version. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn registered_keys_pools_preview() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let row = crate::decisions_export::RULE_VERSION - 1;
        let mut k: Vec<u16> = registered_keys(row).iter().copied().chain(KEYS_POOLS).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Row 11's keys and the handle corrections' (`handle_fix::KEYS`),
/// ascending: the stand-in registry at rule version 11
/// (`Schedule::new_handle_fixes_stand_in`). This crate's tests alone.
#[cfg(test)]
fn registered_keys_handle_fixes_at_11() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut k: Vec<u16> = registered_keys(11).iter().copied().chain(crate::handle_fix::KEYS).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Row 8's keys and the pTDH row's (`KEYS_PTDH`), ascending: the registry
/// of the pTDH row over row 8 (`Rules::ptdh_preview`), whatever rows the
/// table puts between. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn registered_keys_ptdh_over_row_8() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut k: Vec<u16> = registered_keys(8).iter().copied().chain(KEYS_PTDH).collect();
        k.sort_unstable();
        k.dedup();
        k
    })
}

/// Every key 3.2's table names, ascending: the integer keys, rule version
/// 3's two, rule version 4's one and rule version 5's six among them,
/// feesVest, incidentLadder, currencyAsset, the twelve section caps and the
/// two fee resources.
fn keys_all() -> Vec<u16> {
    let mut keys: Vec<u16> = INTEGER_KEYS.iter().map(|k| k.0).collect();
    keys.push(FEES_VEST);
    keys.push(INCIDENT_LADDER);
    keys.push(CURRENCY_ASSET);
    keys.push(IMPORT_FILE_HASH);
    keys.push(WAVES_IMPORT_FILE_HASH);
    keys.push(HANDLE_FIX_FILE_HASH);
    keys.push(ETH_START);
    keys.extend_from_slice(&KEYS_NFT_BRIDGES[..3]);
    keys.push(APPROVALS_CONTRACT);
    keys.extend((1..=SECTIONS as u16).map(|n| SECTION_CAP_BASE + n));
    keys.extend([FEE_RESOURCE_BASE + 1, FEE_RESOURCE_BASE + 2]);
    keys.extend((1..=ETH_LINES).map(|i| ETH_LINE_BASE + i));
    keys.extend((1..=BRIDGE_LINES).map(|i| BRIDGE_LINE_BASE + i));
    keys.extend((1..=BRIDGE_LINES).map(|i| BRIDGE_CONTRACTS_BASE + i));
    keys.sort_unstable();
    keys
}

/// EthStart's CE: uint64 number, bytes32 hash, uint64 timestamp.
pub fn encode_eth_start(e: &EthStart) -> Vec<u8> {
    [&e.number.to_be_bytes()[..], &e.hash, &e.timestamp.to_be_bytes()].concat()
}

/// `v` in `len` bytes, or `None` when it needs more.
fn uint_bytes(v: u128, len: usize) -> Option<Vec<u8>> {
    let b = v.to_be_bytes();
    b[..16 - len].iter().all(|&x| x == 0).then(|| b[16 - len..].to_vec())
}

fn read_uint(b: &[u8]) -> u128 {
    b.iter().fold(0u128, |acc, &x| (acc << 8) | u128::from(x))
}

/// SectionCap's CE.
pub fn encode_section_cap(c: &SectionCap) -> Vec<u8> {
    [&c.max_items.to_be_bytes()[..], &c.max_bytes.to_be_bytes(), &c.max_ru.to_be_bytes()].concat()
}

/// IncidentLadder's CE.
pub fn encode_incident_ladder(l: &IncidentLadder) -> Vec<u8> {
    [l.first, l.second, l.third, l.lookback_days, l.margin_days].iter().flat_map(|x| x.to_be_bytes()).collect()
}

/// FeeResource's CE.
pub fn encode_fee_resource(r: &FeeResourceParams) -> Vec<u8> {
    [
        &[r.kind][..],
        &r.section_id.to_be_bytes(),
        &r.target_per_slot.to_be_bytes(),
        &r.max_per_block.to_be_bytes(),
        &r.min_base_fee.to_be_bytes(),
        &r.change_denominator.to_be_bytes(),
    ]
    .concat()
}

/// RuleParams v1's bytes for a list as given: the header, then the list's
/// count and each `(key, value)`. It encodes any order, as the vectors'
/// refused entries need; `decode_params` refuses one out of order.
pub fn encode_params(params: &[Param]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&SCHEMA_RULE_PARAMS.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
    for (k, v) in params {
        out.extend_from_slice(&k.to_be_bytes());
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(v);
    }
    out
}

/// `paramsHash`: H("6529.RuleParams.v1", keccak256 of RuleParams v1's
/// bytes), the header included also when the params come from a
/// ScheduleEntry (3.3).
pub fn params_hash(params: &[Param]) -> B32 {
    Abi::tagged("6529.RuleParams.v1").bytes32(&keccak256(&encode_params(params))).hash()
}

impl Rules {
    /// Every key this rule set registers with its value, ascending: entry
    /// 0's params for this rule set.
    pub fn params(&self) -> Vec<Param> {
        self.registered().iter().filter_map(|&k| self.param(k).map(|v| (k, v))).collect()
    }

    /// The keys this rule set registers, ascending: its rule version's
    /// (`registered_keys`), or rule set L's (`registered_keys_l`) when
    /// the rule set is rule set L.
    pub fn registered(&self) -> &'static [u16] {
        self.registered_at(self.version)
    }

    /// The keys this rule set's registry gives rule version `version`.
    fn registered_at(&self, version: u32) -> &'static [u16] {
        #[cfg(feature = "test-clock")]
        if self.nft_limits.is_some() && version == self.version && crate::actions::shape(self) {
            return crate::actions::nft_limits::keys();
        }
        #[cfg(feature = "test-clock")]
        if self.action_fixture && version == self.version && crate::actions::shape(self) {
            // The original clocks keep their earlier keys. Only the panel
            // calendar adds the audit reference limit to its predecessor.
            let prior = registered_keys(version - 1);
            if self.model_panel.is_none() {
                return prior;
            }
            static PANEL: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
            return PANEL.get_or_init(|| {
                let mut keys = prior.to_vec();
                if let Err(i) = keys.binary_search(&AUDIT_REF_MAX) {
                    keys.insert(i, AUDIT_REF_MAX);
                }
                keys
            });
        }
        // The handle limits over row 7, test-only (`Rules::handles_preview`).
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::HANDLES_OVER_ROW_7 && version == 8 {
            return registered_keys_handles_over_row_7();
        }
        // P65's own rule set, test-only (`Rules::ptdh_over_row_7`).
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l()
            && self.rule_set.log_keys() == crate::rules::PTDH_OVER_ROW_7
            && version == crate::ptdh::RULE_VERSION
        {
            return registered_keys_ptdh_over_row_7();
        }
        // The paid channels' preview, test-only (`Rules::ai_channels_preview`),
        // at any rule version: row 15's keys, the channels' five among them.
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::AI_CHANNELS_PREVIEW {
            return registered_keys_ai_channels_preview();
        }
        // Founder-run champions' preview, test-only
        // (`Rules::champions_preview`), at any rule version: row 16's keys,
        // the row before the champions', which register none.
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::CHAMPIONS_PREVIEW {
            return registered_keys(crate::champions::RULE_VERSION - 1);
        }
        // The decision export's preview, test-only (`Rules::export_preview`),
        // at any rule version: row 17's keys, the row before the export's,
        // which registers none.
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::EXPORT_PREVIEW {
            return registered_keys(crate::decisions_export::RULE_VERSION - 1);
        }
        // The outbox's preview over it, test-only (`Rules::outbox_preview`),
        // at any rule version: row 17's keys and the outbox's.
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::OUTBOX_PREVIEW {
            return registered_keys_outbox_preview();
        }
        #[cfg(feature = "test-clock")]
        if self.direct_shape() {
            static A: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
            static O: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
            static S: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
            let (keys, extra) = if Self::allowance_net(&self.network_id) {
                (&A, 0x0654)
            } else if Self::set_net(&self.network_id) {
                (&S, 0x1068)
            } else {
                (&O, 0x1027)
            };
            return keys.get_or_init(|| {
                let mut k = registered_keys(18).to_vec();
                k.push(extra);
                k.sort_unstable();
                assert!(k.windows(2).all(|w| w[0] < w[1]));
                k
            });
        }
        #[cfg(feature = "test-clock")]
        if self.display_shape() {
            return crate::rules::rule19::display_keys();
        }
        #[cfg(any(test, feature = "test-clock"))]
        if self.draft_definition_matches(false) || self.draft_definition_matches(true) {
            return crate::rules::rule19::keys();
        }
        // The pools' preview, test-only (`Rules::pools_preview`), at any rule
        // version: row 17's keys and the pools'.
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::POOLS_PREVIEW {
            return registered_keys_pools_preview();
        }
        // The model list's rule set for its tests, test-only
        // (`Rules::ai_models_preview`), at any rule version: its vectors'
        // stand-ins name no row of the table.
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::AI_MODELS_PREVIEW {
            return registered_keys_ai_models_preview();
        }
        // The handle corrections' stand-in registry, this crate's tests
        // alone (`Schedule::new_handle_fixes_stand_in`).
        #[cfg(test)]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::HANDLE_FIXES_AT_11 && version == 11 {
            return registered_keys_handle_fixes_at_11();
        }
        // The AI row over row 9, test-only (`Rules::ai_preview`): row 9's
        // keys at any rule version.
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l() && self.rule_set.log_keys() == crate::rules::AI_OVER_ROW_9 {
            return registered_keys(9);
        }
        // The pTDH row over row 8, test-only (`Rules::ptdh_preview`).
        #[cfg(any(test, feature = "test-clock"))]
        if !self.rule_set.is_l()
            && self.rule_set.log_keys() == crate::rules::PTDH_OVER_ROW_8
            && version == crate::ptdh::RULE_VERSION
        {
            return registered_keys_ptdh_over_row_8();
        }
        if !self.rule_set.is_l() {
            return registered_keys(version);
        }
        // A vector's logs' registry, test-only (`Schedule::new_l_logs`).
        #[cfg(any(test, feature = "test-clock"))]
        if self.rule_set.log_keys() != 0 {
            return registered_keys_l_logs(version, self.rule_set.log_keys());
        }
        registered_keys_l(version)
    }

    /// The keys the rule set's features and 3.2's [L]-key rules read
    /// (`Rules::identities`, `later_key_faults`): its registered keys, or,
    /// at a rule version its registry doesn't know, which registers none,
    /// the same registry's rule version 1 keys, as the reference reads an
    /// unknown rule version (`Schedule`, rule version 1's names). On the
    /// first chain's registry those hold no [L] key, as no registered keys
    /// do; rule set L's hold every one, so rule set L keeps its [L]
    /// features and rules at any rule version.
    pub fn keys_in_force(&self) -> &'static [u16] {
        match self.registered() {
            [] => self.registered_at(1),
            keys => keys,
        }
    }

    /// One key's CE value; `None` for a key with no value here, or a value
    /// past its key's type (a field wider than its key's CE type, such as
    /// `max_tx_bytes`, holding more than a uint32 does), which `params`
    /// then leaves out and `from_params` refuses as missing.
    pub fn param(&self, key: u16) -> Option<Vec<u8>> {
        #[cfg(feature = "test-clock")]
        if let Some(n) = self.nft_limits.and_then(|limits| limits.value(key)) {
            return crate::actions::shape(self).then_some(vec![n]);
        }
        let ce = key_type(key)?;
        match ce {
            Ce::Bool => Some(vec![u8::from(self.fees_vest)]),
            Ce::SectionCap => Some(encode_section_cap(&self.section_cap(key - SECTION_CAP_BASE))),
            Ce::IncidentLadder => Some(encode_incident_ladder(&self.incident_ladder)),
            Ce::Bytes32 if key == IMPORT_FILE_HASH => Some(self.import_file_hash.to_vec()),
            Ce::Bytes32 if key == WAVES_IMPORT_FILE_HASH => Some(self.waves_import_file_hash.to_vec()),
            Ce::Bytes32 if key == HANDLE_FIX_FILE_HASH => Some(self.handle_fix_file_hash.to_vec()),
            Ce::Bytes32 => Some(self.currency_asset.to_vec()),
            Ce::EthStart => Some(encode_eth_start(&self.eth_start)),
            Ce::NftBridge => {
                let p = self.nft_bridges[nft_bridge::index(key)?];
                Some(p.map_or([0; NftBridgeParam::LEN], |v| v.encode()).to_vec())
            }
            Ce::EthLine => {
                let i = usize::from(eth_line_of_key(key)? - 1);
                Some(self.eth_line_params[i].encode().to_vec())
            }
            Ce::BridgeLine => {
                let i = usize::from(bridge_line_of_key(key)? - 1);
                Some(self.bridge_line_keys[i].encode().to_vec())
            }
            Ce::BridgeContracts => {
                let i = usize::from(bridge_contracts_of_key(key)? - 1);
                Some(self.bridge_contracts_keys[i].encode().to_vec())
            }
            Ce::Address => Some(self.approvals_contract.to_vec()),
            Ce::FeeResource => {
                let id = u8::try_from(key - FEE_RESOURCE_BASE).ok()?;
                let (_, r) = self.fee_resources.iter().find(|(i, _)| *i == id)?;
                Some(encode_fee_resource(r))
            }
            _ => uint_bytes(get_integer(self, key)?, ce.width()),
        }
    }

    /// Applies an entry's params over this rule set, all or nothing: keys
    /// strictly ascending, each registered by this rule set (`registered`), each
    /// value decoding exactly under its key's type. Values are not checked
    /// here; `faults` checks them.
    pub fn apply_params(&mut self, params: &[Param]) -> Result<(), ParamError> {
        if params.len() > MAX_PARAMS || params.iter().any(|(_, v)| v.len() > MAX_VALUE_BYTES) {
            return Err(ParamError::TooLarge);
        }
        if params.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(ParamError::NotAscending);
        }
        let mut next = self.clone();
        for (key, value) in params {
            if self.registered().binary_search(key).is_err() {
                return Err(ParamError::NotRegistered(*key));
            }
            next.set_param(*key, value)?;
        }
        *self = next;
        Ok(())
    }

    fn set_param(&mut self, key: u16, value: &[u8]) -> Result<(), ParamError> {
        #[cfg(feature = "test-clock")]
        if let Some(result) = self.nft_limits.and_then(|limits| limits.check(key, value)) {
            return result;
        }
        let ce = key_type(key).ok_or(ParamError::NotRegistered(key))?;
        if value.len() > ce.width() {
            return Err(ParamError::Trailing(key));
        }
        if value.len() < ce.width() {
            return Err(ParamError::Short(key));
        }
        match ce {
            Ce::Bool => {
                self.fees_vest = match value[0] {
                    0 => false,
                    1 => true,
                    _ => return Err(ParamError::Bool(key)),
                }
            }
            Ce::SectionCap => {
                let i = usize::from(key - SECTION_CAP_BASE - 1);
                self.section_caps[i] = SectionCap {
                    max_items: read_uint(&value[0..2]) as u16,
                    max_bytes: read_uint(&value[2..6]) as u32,
                    max_ru: read_uint(&value[6..14]) as u64,
                };
            }
            Ce::IncidentLadder => {
                let u = |i: usize| read_uint(&value[2 * i..2 * i + 2]) as u16;
                self.incident_ladder =
                    IncidentLadder { first: u(0), second: u(1), third: u(2), lookback_days: u(3), margin_days: u(4) };
            }
            // importFileHash (1.14): the identities file a release carries.
            Ce::Bytes32 if key == IMPORT_FILE_HASH => {
                self.import_file_hash = value.try_into().map_err(|_| ParamError::BadValue(key))?;
            }
            // wavesImportFileHash (1.15): the waves file a release carries.
            Ce::Bytes32 if key == WAVES_IMPORT_FILE_HASH => {
                self.waves_import_file_hash = value.try_into().map_err(|_| ParamError::BadValue(key))?;
            }
            // handleFixFileHash (P61 "Handle corrections: rule version
            // 13"): the handle fixes file a release carries.
            Ce::Bytes32 if key == HANDLE_FIX_FILE_HASH => {
                self.handle_fix_file_hash = value.try_into().map_err(|_| ParamError::BadValue(key))?;
            }
            Ce::Bytes32 => {
                // currencyAsset: the asset fees are paid in and a transfer
                // moves (3.6).
                self.currency_asset = value.try_into().map_err(|_| ParamError::BadValue(key))?;
            }
            // ethStart (rule version 13): the Ethereum input's start.
            Ce::EthStart => {
                self.eth_start = EthStart {
                    number: read_uint(&value[0..8]) as u64,
                    hash: value[8..40].try_into().map_err(|_| ParamError::BadValue(key))?,
                    timestamp: read_uint(&value[40..48]) as u64,
                };
            }
            Ce::NftBridge => {
                let i = nft_bridge::index(key).ok_or(ParamError::BadValue(key))?;
                self.nft_bridges[i] = NftBridgeParam::decode(value.try_into().map_err(|_| ParamError::BadValue(key))?);
            }
            // ethLine.<i> (rule version 18): a listed contract's line. Any
            // 63 bytes decode; 3.2's rules check the values (`faults`).
            Ce::EthLine => {
                let i = usize::from(eth_line_of_key(key).ok_or(ParamError::BadValue(key))? - 1);
                self.eth_line_params[i] =
                    crate::eth_lines::EthLineParam::decode(value).ok_or(ParamError::BadValue(key))?;
            }
            // bridgeLine.<i> and bridgeLineContracts.<i> (rule version 18):
            // a bridge line's setting; slot processing applies it.
            Ce::BridgeLine => {
                let i = usize::from(bridge_line_of_key(key).ok_or(ParamError::BadValue(key))? - 1);
                self.bridge_line_keys[i] =
                    crate::bridge::BridgeLineKey::decode(value).ok_or(ParamError::BadValue(key))?;
            }
            Ce::BridgeContracts => {
                let i = usize::from(bridge_contracts_of_key(key).ok_or(ParamError::BadValue(key))? - 1);
                self.bridge_contracts_keys[i] =
                    crate::bridge::BridgeContractsKey::decode(value).ok_or(ParamError::BadValue(key))?;
            }
            // approvalsContract (rule version 18): the approvals contract
            // the chain reads, zero for none.
            Ce::Address => {
                self.approvals_contract = value.try_into().map_err(|_| ParamError::BadValue(key))?;
            }
            Ce::FeeResource => {
                let id = (key - FEE_RESOURCE_BASE) as u8;
                let r = FeeResourceParams {
                    kind: value[0],
                    section_id: read_uint(&value[1..3]) as u16,
                    target_per_slot: read_uint(&value[3..11]) as u64,
                    max_per_block: read_uint(&value[11..19]) as u64,
                    min_base_fee: read_uint(&value[19..35]),
                    change_denominator: read_uint(&value[35..37]) as u16,
                };
                match self.fee_resources.iter_mut().find(|(i, _)| *i == id) {
                    Some(slot) => slot.1 = r,
                    None => {
                        self.fee_resources.push((id, r));
                        self.fee_resources.sort_by_key(|(i, _)| *i);
                    }
                }
            }
            _ => set_integer(self, key, read_uint(value)).ok_or(ParamError::BadValue(key))?,
        }
        Ok(())
    }

    /// Entry 0's rule set: `params` sets every key `rule_version`
    /// registers. The rule version's own definitions (operations, key
    /// types, grants) are rule version 1's (`Rules::v1`); a version this
    /// crate does not know registers no key, so its params are refused, as
    /// is an [L] key.
    pub fn from_params(rule_version: u32, network_id: B32, params: &[Param]) -> Result<Rules, ParamError> {
        Rules::from_params_over(Rules::v1(network_id), rule_version, params)
    }

    /// `from_params` for rule set L (CHAIN-SPEC appendix A), the vectors'
    /// rule set for [L] text: the definitions are `Rules::with_later_ops`'s,
    /// and `params` sets every key rule set L registers, the 22 [L] keys
    /// among them (`registered_keys_l`).
    pub fn from_params_l(rule_version: u32, network_id: B32, params: &[Param]) -> Result<Rules, ParamError> {
        Rules::from_params_over(Rules::with_later_ops(network_id), rule_version, params)
    }

    fn from_params_over(mut r: Rules, rule_version: u32, params: &[Param]) -> Result<Rules, ParamError> {
        r.version = rule_version;
        r.fee_resources.clear();
        r.apply_params(params)?;
        let missing = r.registered().iter().filter(|k| !params.iter().any(|(p, _)| p == *k)).count();
        if missing > 0 {
            return Err(ParamError::Missing(missing));
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_version_1_round_trips() {
        let r = Rules::v1([5; 32]);
        let p = r.params();
        assert_eq!(p.len(), 81);
        assert_eq!(registered(1).len(), 81);
        // Rule version 2 registers rule version 1's keys; 3 those
        // and KEYS_V3; 4, the backup maker, those and KEYS_V4; 5,
        // TDH agreement, and 6, the first chain's switch, those and KEYS_V5;
        // 0 and 7 none. Rule set L knows 1 to 3, each with the same keys.
        assert_eq!(registered(2), registered(1));
        assert_eq!((registered(3).len(), registered(4).len(), registered(5).len()), (83, 84, 90));
        // Row 6 (1.14) adds KEYS_ROW6, row 7 (1.15) KEYS_ROW7, row 8 the
        // handle limits' KEYS_HANDLES (P61 3.2's [8]), row 9 KEYS_ROW9 (1.9's
        // [L] keys and 1.29's everydayReserve), row 10 KEYS_ROW10 (1.36's and
        // 1.32's [L] keys and the pTDH row's seven, P65 11), row 11
        // KEYS_ROW11_ADDED (the rule version 11 families' twelve), row 12
        // KEYS_ROW12_ADDED (created assets' and the 6529 NFT's fourteen), row
        // 13 KEYS_ROW13_ADDED (handleFixFileHash and the Ethereum input's
        // eleven), row 14 KEYS_ROW14_ADDED (the market's two), row 15
        // KEYS_ROW15_ADDED (proposal actions' one and the channels' five),
        // row 16 keeps them, row 17 KEYS_ROW17_ADDED (the delayed payments'
        // three and walletCosignFromRuleVersion), row 18 KEYS_ROW18_ADDED
        // (the approvals', the bridge's, the decision export's and delivery
        // jobs', the outbox's and the listed contracts' 66), and the switch
        // after it, 19, keeps them; 0 and 20 register none.
        assert_eq!(registered(6).len(), registered(5).len() + KEYS_ROW6.len());
        assert!(KEYS_ROW6.iter().all(|k| registered(6).contains(k)));
        assert_eq!(registered(7).len(), registered(6).len() + KEYS_ROW7.len());
        assert!(KEYS_ROW7.iter().all(|k| registered(7).contains(k) && !registered(6).contains(k)));
        assert_eq!(registered(8).len(), registered(7).len() + KEYS_HANDLES.len());
        assert!(KEYS_HANDLES.iter().all(|k| registered(8).contains(k) && !registered(7).contains(k)));
        assert_eq!(registered(9).len(), registered(8).len() + KEYS_ROW9.len());
        assert!(KEYS_ROW9.iter().all(|k| registered(9).contains(k) && !registered(8).contains(k)));
        assert_eq!(registered(10).len(), registered(9).len() + KEYS_ROW10.len());
        assert!(KEYS_ROW10.iter().all(|k| registered(10).contains(k) && !registered(9).contains(k)));
        assert_eq!(registered(11).len(), registered(10).len() + KEYS_ROW11_ADDED.len());
        assert!(KEYS_ROW11_ADDED.iter().all(|k| registered(11).contains(k) && !registered(10).contains(k)));
        assert_eq!(registered(12).len(), registered(11).len() + KEYS_ROW12_ADDED.len());
        assert!(KEYS_ROW12_ADDED.iter().all(|k| registered(12).contains(k) && !registered(11).contains(k)));
        assert!(KEYS_ROW12_ADDED.windows(2).all(|w| w[0] < w[1]) && KEYS_ROW12_ADDED.iter().all(|k| is_asset_key(*k)));
        let mut f11: Vec<u16> = KEYS_ASSETS.iter().chain(&KEYS_NFT).chain(&KEYS_NFT_HELD).copied().collect();
        f11.sort_unstable();
        assert_eq!(f11, KEYS_ROW12_ADDED, "row 12's keys are the assets', the NFT's and its held sends'");
        assert_eq!(registered(13).len(), registered(12).len() + KEYS_ROW13_ADDED.len());
        assert!(KEYS_ROW13_ADDED.iter().all(|k| registered(13).contains(k) && !registered(12).contains(k)));
        let mut row13: Vec<u16> = crate::handle_fix::KEYS.iter().chain(&KEYS_ETHIN).copied().collect();
        row13.sort_unstable();
        assert_eq!(row13, KEYS_ROW13_ADDED, "row 13's keys are the handle corrections' and the Ethereum input's");
        assert_eq!(registered(14).len(), registered(13).len() + KEYS_ROW14_ADDED.len());
        assert!(KEYS_ROW14_ADDED.iter().all(|k| registered(14).contains(k) && !registered(13).contains(k)));
        assert_eq!(registered(15).len(), registered(14).len() + KEYS_ROW15_ADDED.len());
        assert!(KEYS_ROW15_ADDED.iter().all(|k| registered(15).contains(k) && !registered(14).contains(k)));
        let row15: Vec<u16> = crate::proposal_actions::KEYS.iter().chain(&crate::ai_channels::KEYS).copied().collect();
        assert_eq!(row15, KEYS_ROW15_ADDED, "row 15's keys are proposal actions' and the channels'");
        assert!(KEYS_ROW15_ADDED.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(registered(16), registered(15));
        assert_eq!(registered(17).len(), registered(16).len() + KEYS_ROW17_ADDED.len());
        assert!(KEYS_ROW17_ADDED.iter().all(|k| registered(17).contains(k) && !registered(16).contains(k)));
        let row17: Vec<u16> = crate::holds::KEYS_HOLDS.iter().chain(&KEYS_COSIGN).copied().collect();
        assert_eq!(row17, KEYS_ROW17_ADDED, "row 17's keys are the delayed payments' and co-signing's");
        assert!(KEYS_ROW17_ADDED.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(registered(18).len(), registered(17).len() + KEYS_ROW18_ADDED.len());
        assert!(KEYS_ROW18_ADDED.iter().all(|k| registered(18).contains(k) && !registered(17).contains(k)));
        let mut row18: Vec<u16> = KEYS_APPROVALS
            .iter()
            .chain(&KEYS_BRIDGE)
            .chain(&KEYS_DELIVERY)
            .chain(&KEYS_OUTBOX)
            .chain(&KEYS_ETHLINES)
            .copied()
            .collect();
        row18.sort_unstable();
        assert_eq!(row18, KEYS_ROW18_ADDED, "row 18's keys are its five keyed families'");
        assert!(KEYS_ROW18_ADDED.windows(2).all(|w| w[0] < w[1]));
        let mut row19 = registered(18).to_vec();
        row19.extend([
            0x0643, 0x0644, 0x0645, 0x0646, 0x0654, 0x0803, 0x0804, 0x0b6f, 0x0d01, 0x0d02, 0x0d03, 0x0d04, 0x0d05,
            0x0d06, 0x0d09, 0x0d0a, 0x0d0b, 0x0d0c, 0x0d0d, 0x0d0e, 0x0d0f, 0x0d11, 0x0d12, 0x0d13, 0x0d14, 0x0d16,
            0x0d17, 0x0d18, 0x1007, 0x1009, 0x1027, 0x1030, 0x1031, 0x1032, 0x1033, 0x1034, 0x1035, 0x1036, 0x1039,
            0x103b, 0x103c, 0x103d, 0x1040, 0x1041, 0x1042, 0x1048, 0x1049, 0x104a, 0x104b, 0x104d, 0x1068, 0x1069,
        ]);
        row19.sort_unstable();
        assert_eq!(registered(19), row19);
        let mut row20 = row19.clone();
        row20.push(0x021d);
        row20.push(AUDIT_REF_MAX);
        row20.extend(KEYS_NFT_AGREEMENTS);
        row20.extend(KEYS_NFT_BRIDGES);
        row20.sort_unstable();
        assert_eq!(registered(20), row20);
        let mut row21 = row20;
        row21.push(HANDLE_MIN_LEVEL);
        row21.sort_unstable();
        assert_eq!(registered(21), row21);
        assert_eq!(registered(FIRST_CHAIN_SWITCH_RULE_VERSION), row21);
        assert!(registered(0).is_empty() && registered(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1).is_empty());
        assert_eq!((registered_keys_l(2), registered_keys_l(3)), (registered_keys_l(1), registered_keys_l(1)));
        assert!(registered_keys_l(0).is_empty() && registered_keys_l(4).is_empty());
        // currencyAsset's CE: $fake6529's id (3.2, 3.6).
        let currency = p.iter().find(|(k, _)| *k == CURRENCY_ASSET).unwrap();
        assert_eq!(currency.1, crate::ids::asset_fake6529().to_vec());
        assert_eq!(key_name_type(CURRENCY_ASSET), Some(("currencyAsset".into(), Ce::Bytes32)));
        // incidentLadder's CE: five uint16, rule version 1's 30, 365,
        // 1,461, 730 and 7 (3.2, 8.5).
        let ladder = p.iter().find(|(k, _)| *k == INCIDENT_LADDER).unwrap();
        assert_eq!(ladder.1, [0, 30, 1, 109, 5, 181, 2, 218, 0, 7]);
        assert_eq!(key_name_type(INCIDENT_LADDER), Some(("incidentLadder".into(), Ce::IncidentLadder)));
        assert_eq!(Rules::from_params(1, [5; 32], &p), Ok(r.clone()));
        // A later entry changes one value; out of order, a key twice, an
        // unregistered key and a long value are refused, leaving it as it was.
        let mut s = r.clone();
        s.apply_params(&[(0x0603, 5_900_000u64.to_be_bytes().to_vec())]).unwrap();
        assert_eq!(s.max_tx_work, 5_900_000);
        for (bad, err) in [
            (vec![(0x0604, vec![0, 1]), (0x0603, vec![0; 8])], ParamError::NotAscending),
            (vec![(0x0603, vec![0; 8]), (0x0603, vec![0; 8])], ParamError::NotAscending),
            (vec![(0x0713, vec![0; 37])], ParamError::NotRegistered(0x0713)),
            (vec![(0x0101, vec![0; 5])], ParamError::Trailing(0x0101)),
            (vec![(0x0101, vec![0; 3])], ParamError::Short(0x0101)),
            (vec![(0x0906, vec![2])], ParamError::Bool(0x0906)),
        ] {
            let mut t = s.clone();
            assert_eq!(t.apply_params(&bad), Err(err));
            assert_eq!(t, s);
        }
        let mut short = p.clone();
        short.retain(|(k, _)| *k != 0x0712);
        assert_eq!(Rules::from_params(1, [5; 32], &short), Err(ParamError::Missing(1)));
        // Rule version 2 (the join rules, the vectors' switch) registers
        // rule version 1's keys; 3 needs KEYS_V3 too, 4
        // KEYS_V4 as well, 5 and 6 KEYS_V5 as well, 7 KEYS_ROW7 as well,
        // 8 KEYS_HANDLES as well, 9 KEYS_ROW9 as well, 10 KEYS_ROW10 as well,
        // 11 KEYS_ROW11_ADDED as well, 12 KEYS_ROW12_ADDED as well, 13
        // KEYS_ROW13_ADDED as well, 14 KEYS_ROW14_ADDED as well, 15 and 16
        // KEYS_ROW15_ADDED as well, 17 KEYS_ROW17_ADDED as well, 18 and 19
        // KEYS_ROW18_ADDED as well; 20 registers nothing.
        assert_eq!(Rules::from_params(2, [5; 32], &p), Ok(Rules { version: 2, ..r.clone() }));
        assert_eq!(Rules::from_params(3, [5; 32], &p), Err(ParamError::Missing(2)));
        assert_eq!(Rules::from_params(4, [5; 32], &p), Err(ParamError::Missing(3)));
        assert_eq!(Rules::from_params(5, [5; 32], &p), Err(ParamError::Missing(9)));
        assert_eq!(Rules::from_params(6, [5; 32], &p), Err(ParamError::Missing(9 + KEYS_ROW6.len())));
        let row7 = 9 + KEYS_ROW6.len() + KEYS_ROW7.len();
        assert_eq!(Rules::from_params(7, [5; 32], &p), Err(ParamError::Missing(row7)));
        let row8 = row7 + KEYS_HANDLES.len();
        assert_eq!(Rules::from_params(8, [5; 32], &p), Err(ParamError::Missing(row8)));
        let row9 = row8 + KEYS_ROW9.len();
        assert_eq!(Rules::from_params(9, [5; 32], &p), Err(ParamError::Missing(row9)));
        let row10 = row9 + KEYS_ROW10.len();
        assert_eq!(Rules::from_params(10, [5; 32], &p), Err(ParamError::Missing(row10)));
        let row11 = row10 + KEYS_ROW11_ADDED.len();
        assert_eq!(Rules::from_params(11, [5; 32], &p), Err(ParamError::Missing(row11)));
        let row12 = row11 + KEYS_ROW12_ADDED.len();
        assert_eq!(Rules::from_params(12, [5; 32], &p), Err(ParamError::Missing(row12)));
        let row13 = row12 + KEYS_ROW13_ADDED.len();
        assert_eq!(Rules::from_params(13, [5; 32], &p), Err(ParamError::Missing(row13)));
        let row14 = row13 + KEYS_ROW14_ADDED.len();
        assert_eq!(Rules::from_params(14, [5; 32], &p), Err(ParamError::Missing(row14)));
        let row15 = row14 + KEYS_ROW15_ADDED.len();
        assert_eq!(Rules::from_params(15, [5; 32], &p), Err(ParamError::Missing(row15)));
        assert_eq!(Rules::from_params(16, [5; 32], &p), Err(ParamError::Missing(row15)));
        let row17 = row15 + KEYS_ROW17_ADDED.len();
        assert_eq!(Rules::from_params(17, [5; 32], &p), Err(ParamError::Missing(row17)));
        let row18 = row17 + KEYS_ROW18_ADDED.len();
        assert_eq!(Rules::from_params(18, [5; 32], &p), Err(ParamError::Missing(row18)));
        let row19 = row18 + 52;
        assert_eq!(Rules::from_params(19, [5; 32], &p), Err(ParamError::Missing(row19)));
        let switch = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        let row20 = row19 + 2 + KEYS_NFT_AGREEMENTS.len() + KEYS_NFT_BRIDGES.len();
        assert_eq!(Rules::from_params(20, [5; 32], &p), Err(ParamError::Missing(row20)));
        let row21 = row20 + 1;
        assert_eq!(Rules::from_params(21, [5; 32], &p), Err(ParamError::Missing(row21)));
        assert_eq!(Rules::from_params(switch, [5; 32], &p), Err(ParamError::Missing(row21)));
        assert_eq!(Rules::from_params(switch + 1, [5; 32], &p), Err(ParamError::NotRegistered(0x0101)));
        // A value past its key's type is no value, never a cut one.
        let wide = Rules { max_tx_bytes: 1 << 32, max_payout_recipients: 1 << 16, ..r.clone() };
        assert_eq!((wide.param(0x0204), wide.param(0x060F)), (None, None));
        assert_eq!(Rules { max_tx_bytes: u32::MAX as usize, ..r.clone() }.param(0x0204), Some(vec![0xff; 4]));
        assert_eq!(wide.params().len(), 79);
        assert_eq!(Rules::from_params(1, [5; 32], &wide.params()), Err(ParamError::Missing(2)));
        // currencyAsset, a bytes32.
        let mut c = r.clone();
        c.apply_params(&[(CURRENCY_ASSET, vec![9; 32])]).unwrap();
        assert_eq!(c.currency_asset, [9; 32]);
        assert_eq!(c.clone().apply_params(&[(CURRENCY_ASSET, vec![9; 31])]), Err(ParamError::Short(CURRENCY_ASSET)));
    }

    /// Rule version 1 registers 3.2's keys but the 22 [L] keys; rule set L
    /// (appendix A) registers all 103, and only it takes an [L] key.
    #[test]
    fn rule_set_l_registers_the_later_keys() {
        let later: Vec<u16> = (0..=u16::MAX).filter(|k| is_later_key(*k)).collect();
        assert_eq!(later.len(), 22);
        assert_eq!(registered_keys_l(1).len(), 103);
        assert!(crate::versions::JOINT_KEYS.iter().all(|k| !registered_keys_l(1).contains(k)));
        assert_eq!(registered_keys(1).len() + later.len(), registered_keys_l(1).len());
        assert!(later.iter().all(|k| registered_keys_l(1).contains(k) && !is_registered(1, *k)));
        assert_eq!(registered_keys_l(2), registered_keys_l(1));
        assert_eq!(registered_keys(2), registered_keys(1));
        // Rule set L knows rule version 3, grantJoin's switch (8.9), with
        // the same keys, never KEYS_V3, and rule version 4 not at all.
        assert_eq!(registered_keys_l(3), registered_keys_l(1));
        assert!(KEYS_V3.iter().chain(&KEYS_V4).chain(&KEYS_V5).all(|k| !registered_keys_l(1).contains(k)));
        assert!(registered_keys_l(4).is_empty());
        let (v1, l) = (Rules::v1([5; 32]), Rules::with_later_ops([5; 32]));
        let (p1, pl) = (v1.params(), l.params());
        assert_eq!((p1.len(), pl.len()), (81, 103));
        assert_eq!(Rules::from_params_l(1, [5; 32], &pl), Ok(l.clone()));
        assert_eq!(Rules::from_params(1, [5; 32], &pl), Err(ParamError::NotRegistered(0x0605)));
        assert_eq!(Rules::from_params_l(1, [5; 32], &p1), Err(ParamError::Missing(22)));
        // A later entry may set an [L] key under rule set L alone.
        let one = [(0x0612, 1u128.to_be_bytes().to_vec())];
        assert_eq!(v1.clone().apply_params(&one), Err(ParamError::NotRegistered(0x0612)));
        let mut l2 = l.clone();
        l2.apply_params(&one).unwrap();
        assert_eq!(l2.min_pending_amount, 1);
        // Launch's exclusion values differ (8.5), and systemWorkBps, 1,000
        // in rule version 1 and 250 in rule set L (3.2), and
        // paddedVoteBytes, 466 in rule version 1 and 498 in rule
        // set L (3.2); every other shared key has rule set L's value.
        let diff: Vec<u16> = p1.iter().filter(|x| !pl.contains(x)).map(|x| x.0).collect();
        assert_eq!(diff, [0x0203, 0x040A, 0x040B, 0x0801]);
        assert_eq!((v1.padded_vote_bytes, l.padded_vote_bytes), (466, 498));
    }

    /// Rule version 3's keys (3.3, the reference's
    /// KEYS_V3 and REGISTERED): proposerWindowEpochs and vestRule, two
    /// uint16 that rule versions 3 and 4 register and 1, 2 and rule set L
    /// don't. Their values in rule version 1's and rule set L's rule sets
    /// keep 8.2's draw and 7.4's release: 0 and 1. An entry raising the
    /// rule version to 3 sets them; one at rule version 2 can't.
    #[test]
    fn rule_version_3s_keys() {
        assert_eq!(KEYS_V3, [0x040C, 0x090C]);
        assert_eq!(key_name_type(0x040C), Some(("proposerWindowEpochs".into(), Ce::U16)));
        assert_eq!(key_name_type(0x090C), Some(("vestRule".into(), Ce::U16)));
        assert_eq!((0..=u16::MAX).filter(|k| is_v3_key(*k)).collect::<Vec<_>>(), KEYS_V3);
        assert!(KEYS_V3.iter().all(|k| !is_later_key(*k)));
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let with: Vec<u16> = registered_keys(v).iter().copied().filter(|k| is_v3_key(*k)).collect();
            assert_eq!(with, if v >= 3 { KEYS_V3.to_vec() } else { vec![] }, "rule version {v}");
            let others: Vec<u16> = registered_keys(v)
                .iter()
                .copied()
                .filter(|k| {
                    !is_v3_key(*k)
                        && !is_v4_key(*k)
                        && !is_v5_key(*k)
                        && !KEYS_ROW6.contains(k)
                        && !KEYS_ROW7.contains(k)
                        && !KEYS_HANDLES.contains(k)
                        && *k != HANDLE_MIN_LEVEL
                        && !KEYS_AI_MODELS.contains(k)
                        && !KEYS_ROW9.contains(k)
                        && !KEYS_ROW10.contains(k)
                        && !KEYS_ROW11_ADDED.contains(k)
                        && !KEYS_ROW12_ADDED.contains(k)
                        && !KEYS_ETHIN.contains(k)
                        && !KEYS_ROW13_ADDED.contains(k)
                        && !KEYS_ROW14_ADDED.contains(k)
                        && !KEYS_ROW15_ADDED.contains(k)
                        && !KEYS_ROW17_ADDED.contains(k)
                        && !KEYS_ROW18_ADDED.contains(k)
                        && !crate::versions::JOINT_KEYS.contains(k)
                        && !crate::versions::ACTION_KEYS.contains(k)
                        && !is_ai_models_key(*k)
                        && !KEYS_NETWORK.contains(k)
                        && !KEYS_POOLS.contains(k)
                })
                .collect();
            assert_eq!(others, registered_keys(1), "rule version {v}");
        }
        let (v1, l) = (Rules::v1([5; 32]), Rules::with_later_ops([5; 32]));
        assert_eq!((v1.proposer_window_epochs, v1.vest_rule), (0, 1));
        assert_eq!((l.proposer_window_epochs, l.vest_rule), (0, 1));
        // Rule version 1's values with the two keys at rule version 3:
        // a rule set rule version 1's but for its version.
        let mut p3 = v1.params();
        p3.extend([(0x040C, vec![0, 0]), (0x090C, vec![0, 1])]);
        p3.sort_unstable();
        let r3 = Rules::from_params(3, [5; 32], &p3).unwrap();
        assert_eq!(r3, Rules { version: 3, ..v1.clone() });
        assert_eq!(r3.params(), p3);
        // Rule version 4 needs backupDelayMs too.
        assert_eq!(Rules::from_params(4, [5; 32], &p3), Err(ParamError::Missing(1)));
        assert_eq!(Rules::from_params(2, [5; 32], &p3), Err(ParamError::NotRegistered(0x040C)));
        assert_eq!(Rules::from_params_l(3, [5; 32], &p3), Err(ParamError::NotRegistered(0x040C)));
        // An entry at rule version 3 sets them; at rule version 2 it can't.
        let set = [(0x040C, 4u16.to_be_bytes().to_vec()), (0x090C, 2u16.to_be_bytes().to_vec())];
        let mut at3 = Rules { version: 3, ..v1.clone() };
        at3.apply_params(&set).unwrap();
        assert_eq!((at3.proposer_window_epochs, at3.vest_rule), (4, 2));
        let mut at2 = Rules { version: 2, ..v1.clone() };
        assert_eq!(at2.apply_params(&set), Err(ParamError::NotRegistered(0x040C)));
        let mut l3 = Rules { version: 3, ..l.clone() };
        assert_eq!(l3.apply_params(&set), Err(ParamError::NotRegistered(0x040C)));
    }

    /// Rule version 4's key (3.3, the reference's KEYS_V4 and REGISTERED):
    /// backupDelayMs, a uint32 that rule versions 4 and 5 and the switch
    /// after them, 6, register and 1 to 3 and rule set L don't. Rule version
    /// 1's and rule set L's rule sets hold 0, no backup. An entry at rule
    /// version 4 sets it; one at rule version 3 can't.
    #[test]
    fn rule_version_4s_key() {
        assert_eq!(KEYS_V4, [0x0105]);
        assert_eq!(key_name_type(0x0105), Some(("backupDelayMs".into(), Ce::U32)));
        assert_eq!((0..=u16::MAX).filter(|k| is_v4_key(*k)).collect::<Vec<_>>(), KEYS_V4);
        assert!(!is_later_key(0x0105) && !is_v3_key(0x0105));
        for v in 0..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1 {
            let switch = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            assert_eq!(is_registered(v, 0x0105), (4..=switch).contains(&v), "rule version {v}");
            assert!(!registered_keys_l(v).contains(&0x0105), "rule set L at rule version {v}");
        }
        let v1 = Rules::v1([5; 32]);
        assert_eq!((v1.backup_delay_ms, Rules::with_later_ops([5; 32]).backup_delay_ms), (0, 0));
        // Rule version 3's rule set with the key at 15,000: rule version 4's
        // entry over rule version 1's values.
        let mut p4 = Rules { version: 3, ..v1.clone() }.params();
        p4.push((0x0105, 15_000u32.to_be_bytes().to_vec()));
        p4.sort_unstable();
        let r4 = Rules::from_params(4, [5; 32], &p4).unwrap();
        assert_eq!(r4, Rules { version: 4, backup_delay_ms: 15_000, ..v1.clone() });
        assert_eq!(r4.params(), p4);
        assert_eq!(Rules::from_params(3, [5; 32], &p4), Err(ParamError::NotRegistered(0x0105)));
        let set = [(0x0105, 15_000u32.to_be_bytes().to_vec())];
        let mut at4 = Rules { version: 4, ..v1.clone() };
        at4.apply_params(&set).unwrap();
        assert_eq!(at4.backup_delay_ms, 15_000);
        let mut at3 = Rules { version: 3, ..v1.clone() };
        assert_eq!(at3.apply_params(&set), Err(ParamError::NotRegistered(0x0105)));
        // A uint32: two bytes don't decode, five are trailing.
        assert_eq!(at4.clone().apply_params(&[(0x0105, vec![0x3a, 0x98])]), Err(ParamError::Short(0x0105)));
        assert_eq!(at4.clone().apply_params(&[(0x0105, vec![0; 5])]), Err(ParamError::Trailing(0x0105)));
    }

    /// Rule version 5's keys (3.3, 8.10): tdhAgreeMode (uint8) and
    /// tdhPendingDays, tdhAttestItemsMax, tdhAttestKeysMax, tdhFloorNum and
    /// tdhFloorDen (uint16), 0x0A04 to 0x0A09, which rule version 5 and the
    /// switch after it, 6, register and 1 to 4 and rule set L don't. Rule
    /// version 1's and rule set L's rule sets hold the equality rule's mode
    /// 0 and rule version 5's other values. An entry at rule version 5 sets
    /// them; one at rule version 4 can't, and rule version 4's params,
    /// encodings and rule sets are as they were (`is_v5_key` filters them
    /// out of every earlier registry).
    #[test]
    fn rule_version_5s_keys() {
        assert_eq!(KEYS_V5, [0x0A04, 0x0A05, 0x0A06, 0x0A07, 0x0A08, 0x0A09]);
        assert_eq!(TDH_AGREE_MODE, 0x0A04);
        let names: Vec<(String, Ce)> = KEYS_V5.iter().map(|k| key_name_type(*k).unwrap()).collect();
        let want = [
            ("tdhAgreeMode", Ce::U8),
            ("tdhPendingDays", Ce::U16),
            ("tdhAttestItemsMax", Ce::U16),
            ("tdhAttestKeysMax", Ce::U16),
            ("tdhFloorNum", Ce::U16),
            ("tdhFloorDen", Ce::U16),
        ];
        assert_eq!(names, want.map(|(n, ce)| (n.to_string(), ce)));
        assert_eq!((0..=u16::MAX).filter(|k| is_v5_key(*k)).collect::<Vec<_>>(), KEYS_V5);
        assert!(KEYS_V5.iter().all(|k| !is_later_key(*k) && !is_v3_key(*k) && !is_v4_key(*k)));
        // 0x0A0A is not a key.
        assert_eq!(key_name_type(0x0A0A), None);
        let switch = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        for v in 0..=switch + 1 {
            for k in KEYS_V5 {
                assert_eq!(is_registered(v, k), (5..=switch).contains(&v), "rule version {v}, key 0x{k:04X}");
                assert!(!registered_keys_l(v).contains(&k), "rule set L at rule version {v}");
            }
        }
        // Rule versions 1 to 4 register what they did at rc.24: 81, 81, 83
        // and 84 keys, none of 0x0A04 to 0x0A09.
        assert_eq!([1, 2, 3, 4].map(|v| registered(v).len()), [81, 81, 83, 84]);
        assert!((1..=4).all(|v| registered(v).iter().all(|k| !is_v5_key(*k))));
        let (v1, l) = (Rules::v1([5; 32]), Rules::with_later_ops([5; 32]));
        for r in [&v1, &l] {
            assert_eq!(
                (r.tdh_agree_mode, r.tdh_pending_days, r.tdh_attest_items_max, r.tdh_attest_keys_max),
                (0, 7, 2, 4_096)
            );
            assert_eq!((r.tdh_floor_num, r.tdh_floor_den), (3, 4));
            assert_eq!(r.tdh_agree_mode(), 0);
        }
        // Rule version 4's rule set with the six keys at rule version 5's
        // entry's values: rule version 5's from its params.
        let v4 = Rules { version: 4, backup_delay_ms: 15_000, ..v1.clone() };
        let mut p5 = v4.params();
        let set: Vec<Param> = vec![
            (0x0A04, vec![1]),
            (0x0A05, 7u16.to_be_bytes().to_vec()),
            (0x0A06, 2u16.to_be_bytes().to_vec()),
            (0x0A07, 4_096u16.to_be_bytes().to_vec()),
            (0x0A08, 3u16.to_be_bytes().to_vec()),
            (0x0A09, 4u16.to_be_bytes().to_vec()),
        ];
        p5.extend(set.iter().cloned());
        p5.sort_unstable();
        let r5 = Rules::from_params(5, [5; 32], &p5).unwrap();
        assert_eq!(r5, Rules { version: 5, tdh_agree_mode: 1, ..v4.clone() });
        assert_eq!(r5.params(), p5);
        assert_eq!(r5.tdh_agree_mode(), 1);
        assert_eq!(Rules::from_params(4, [5; 32], &p5), Err(ParamError::NotRegistered(0x0A04)));
        assert_eq!(Rules::from_params(5, [5; 32], &v4.params()), Err(ParamError::Missing(6)));
        // An entry at rule version 5 sets them; at rule version 4 it can't.
        let mut at5 = Rules { version: 5, ..v4.clone() };
        at5.apply_params(&set).unwrap();
        assert_eq!(at5, r5);
        let mut at4 = v4.clone();
        assert_eq!(at4.apply_params(&set), Err(ParamError::NotRegistered(0x0A04)));
        assert_eq!(at4, v4);
        // Rule version 4's params don't move: the rule set holds the new
        // fields but encodes none of them.
        assert_eq!(v4.params().len(), 84);
        assert!(v4.params().iter().all(|(k, _)| !is_v5_key(*k)));
        // The widths: a uint8 and five uint16.
        assert_eq!(at5.clone().apply_params(&[(0x0A04, vec![0, 1])]), Err(ParamError::Trailing(0x0A04)));
        assert_eq!(at5.clone().apply_params(&[(0x0A05, vec![7])]), Err(ParamError::Short(0x0A05)));
        assert_eq!(at5.clone().apply_params(&[(0x0A09, vec![0, 0, 4])]), Err(ParamError::Trailing(0x0A09)));
    }
}
