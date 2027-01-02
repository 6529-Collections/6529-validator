"""P61 section 9: the number registry, as data.

Every numbered space the specs share, with what is assigned, the blocks
reserved for known features, and the free ranges. Section 9 of the rule specification
is rendered from this file (`python registry.py markdown`), and the
selftest checks that the two agree, that no two rows of a space overlap,
and that every number the reference uses lies in an assigned or reserved
row.

    python registry.py markdown          print section 9's tables
    python registry.py check FILE.tsv... check other specs' claims

A claims file is tab-separated with the header
`space number name doc section status` (the form 9.5 gives). The check
fails when two documents give one number different names, when a
document claims a number in another feature's block, and when a claim
lies in a free or never-assigned range. It also reads claims/specs.tsv
the other way, and fails when the registry assigns a number there that
no claim lists.
"""

import os
import re
import sys

# status: assigned (in rule version 1's specs: P28, P31, P40, P61),
# proposed (claimed by a draft feature spec, moves only through here),
# reserved (held for a named feature), free, never.
OWNERS = {
    "P28": "P28", "P31": "P31", "P39": "P39", "P40": "P40", "P41": "P41",
    "P49": "P49", "P53": "P53", "P58": "P58", "P61": "P61",
    "AI": "6529 AI", "CHAMPIONS": "Champions", "STREAMS": "Streams",
    "GROUPS": "Identity groups", "ORGS": "Organizations and DUNAs",
    "BRIDGE": "Bridge", "ASSETS": "Assets and NFTs", "AMM": "AMM pools",
    "ZKVOTE": "Anonymous voting", "AGENTS": "Agents", "XTDH": "xTDH",
    "-": "-",
}

SPACES = []      # (key, title, width, rule sentence, rows)


def space(key, title, width, rule, rows):
    SPACES.append((key, title, width, rule, rows))


A, PR, R, F, N = "assigned", "proposed", "reserved", "free", "never"

space("module", "Modules", 8,
      "The high byte of an opType. A module's failures are 0x2000 + "
      "(module << 8) + k, k from 0x01 to 0xFF, so modules stop at 0xCF.",
      [
          (0x00, 0x00, N, "-", "No operation has module 0"),
          (0x01, 0x0F, A, "P40", "Identity, keys, capabilities, groups, "
           "waves, decisions, ratings, xTDH, money, sponsorship, escrow, "
           "validators, external inputs, protocol change, system (P40 "
           "3.1, which gives their family and error groups)"),
          (0x10, 0x10, A, "AI", "Inference; family group 0x12, errors "
           "0x30xx; opened by rule version 10 (1.17)"),
          (0x11, 0x11, PR, "CHAMPIONS", "Champions; family group 0x14, "
           "errors 0x31xx"),
          (0x12, 0x12, R, "ORGS", "P43, P57, P08; family group 0x15, "
           "errors 0x32xx"),
          (0x13, 0x13, R, "BRIDGE", "P04, P11, P24 section 9's BRIDGE_LOCK, "
           "_BURN, _CLAIM; family group 0x16, errors 0x33xx"),
          (0x14, 0x14, R, "ASSETS", "P14's assets, P15's NFTs and orders; "
           "family group 0x17, errors 0x34xx"),
          (0x15, 0x15, R, "AMM", "P14's pools; family group 0x18, errors "
           "0x35xx"),
          (0x16, 0x16, R, "ZKVOTE", "P55's ZK_BALLOT, ZK_CARRY; family "
           "group 0x19, errors 0x36xx"),
          (0x17, 0x17, R, "AGENTS", "P46's mandates and service deposits; "
           "family group 0x1A, errors 0x37xx"),
          (0x18, 0x18, A, "ASSETS", "NFT governance, court and accounts "
           "(NF7 through NF9), family group 0x1B, errors 0x38xx"),
          (0x19, 0x19, F, "-", "One module for a later feature"),
          (0x1A, 0x1A, R, "P61", "Records, provisional until a use is "
           "decided (Messaging devices and records); family group 0x1D, "
           "errors 0x3Axx"),
          (0x1B, 0xCF, F, "-", "181 modules for features not yet known"),
          (0xD0, 0xFF, N, "-", "Their error groups would reach the fault "
           "range 0xF000"),
      ])

space("opType", "Operation codes", 16,
      "opType = module << 8 | index. Indices 0x01-0xEF are operations "
      "(P40 had 0x01-0x3F; this registry opens 0x40-0xEF), 0xF0-0xFF "
      "pseudo-operations (grant rights, never transactions), index 0x00 "
      "never. In P40's modules, P24's remaining operations take the next "
      "free index of their module below 0x40; 0x80-0xEF of every module "
      "is free.",
      [
          (0x0101, 0x0104, A, "P40", "IDENTITY_CREATE, PROFILE_REPLACE, "
           "HANDLE_CLAIM, ACCOUNT_CONTROL_CHANGE"),
          (0x0105, 0x0106, A, "P61", "POLICY_SET, RECOVERY_START"),
          (0x0107, 0x0107, R, "P61", "SAFE_LINK (appendix C.1)"),
          (0x0108, 0x010E, A, "P61", "PROPOSAL_CREATE, PROPOSAL_APPROVE, "
           "SHARED_CREATE, POLICY_CANCEL, PROPOSAL_EXECUTE, IDENTITY_KEEP, "
           "IDENTITY_LEAVE"),
          (0x010F, 0x0110, A, "P61", "IDENTITY_JOIN, IDENTITY_REMOVE (1.14, "
           "rule version 6)"),
          (0x0111, 0x0111, R, "GROUPS", "Identity groups"),
          (0x0112, 0x0112, A, "P61", "IDENTITY_EXIT (rule version 10)"),
          (0x0113, 0x0114, A, "P61", "IDENTITY_MERGE, IDENTITY_MERGE_STEP "
           "(identity merges, rule version 10)"),
          (0x0115, 0x011F, R, "GROUPS", "Identity groups: change cancel, "
           "opt in and out"),
          (0x0120, 0x0121, A, "P61", "DELEGATION_SET, DELEGATION_REVOKE "
           "(1.14, rule version 6)"),
          (0x0122, 0x0124, A, "P61", "DELEGATION_MANAGER_SET, "
           "DELEGATION_MANAGER_REVOKE, DELEGATION_RENOUNCE (rule version "
           "10)"),
          (0x0125, 0x0125, R, "GROUPS", "Ethereum approvals"),
          (0x0126, 0x0127, A, "P61", "WALLET_DELEGATE_SET, "
           "WALLET_DELEGATE_RENOUNCE (a contract wallet's delegate, rule "
           "version 19)"),
          (0x0128, 0x0128, A, "P61", "APPROVAL_PROVE (6529 Approvals v2 "
           "on Ethereum, rule version 18)"),
          (0x0129, 0x012F, R, "GROUPS", "Ethereum approvals"),
          (0x0130, 0x0130, A, "P61", "HANDLE_RELEASE (rule version 10)"),
          (0x0131, 0x0132, A, "P61", "PROFILE_STATEMENT_SET, "
           "PROFILE_STATEMENT_REMOVE (rule version 10)"),
          (0x0133, 0x013F, R, "P40", "P24's other identity operations: "
           "PROFILE_WAVE_SET, principal close"),
          (0x0140, 0x0140, A, "P61", "WALLET_LOCK (passkeys and native "
           "wallets, rule version 9)"),
          (0x0141, 0x0141, A, "P61", "VALIDATOR_SEAT_SET (the identity's "
           "validator seat, rule version 12)"),
          (0x0142, 0x0142, A, "P61", "PAYMENT_HOLD (delayed large payments, "
           "rule version 17)"),
          (0x0143, 0x015F, R, "P61", "Shared accounts and policies, later "
           "rule versions (C.2)"),
          (0x0201, 0x0201, A, "P40", "NONCE_SKIP"),
          (0x0210, 0x0211, A, "P61", "MLS_DEVICE_SET, MLS_DEVICE_REMOVE "
           "(messaging devices)"),
          (0x0212, 0x0217, R, "P58", "Later device operations"),
          (0x02F0, 0x02F0, R, "P28", "COSIGN, a pseudo-operation (P31 "
           "2.9)"),
          (0x0301, 0x0303, A, "P40", "CAPABILITY_GRANT, CAPABILITY_ACCEPT, "
           "CAPABILITY_REVOKE"),
          (0x0401, 0x0404, A, "P40", "GROUP_CREATE, GROUP_REPLACE, "
           "ROLE_GRANT, ROLE_REVOKE"),
          (0x0501, 0x0504, A, "P40", "WAVE_CREATE, WAVE_POLICY_REPLACE, "
           "WAVE_CLOSE, MODERATION_DECIDE"),
          (0x0505, 0x0508, A, "P61", "CURATION_CREATE, CURATION_REPLACE, "
           "CURATION_CLOSE, CURATION_ENTRY_SET (Curation)"),
          (0x0509, 0x0509, A, "P61", "CURATION_POST_SET (Public posts)"),
          (0x0510, 0x0515, A, "P61", "PRIVATE_GROUP_CREATE, "
           "KEY_EPOCH_COMMIT, KEY_EPOCH_PROPOSAL, KEY_EPOCH_REPAIR, "
           "PRIVATE_GROUP_RESTART, PRIVATE_GROUP_PAYER_SET (private "
           "groups)"),
          (0x0516, 0x051F, R, "P58", "Private groups and key epochs, "
           "later"),
          (0x05F0, 0x05F0, A, "P40", "DISCUSS, a pseudo-operation"),
          (0x0601, 0x0606, A, "P40", "WAVE_PAUSE_SET, WAVE_PAUSE_REMOVE, "
           "DECISION_OPEN, SUBMISSION_CREATE, SUBMISSION_WITHDRAW, "
           "VOTE_SET"),
          (0x0607, 0x060A, A, "P61", "POLL_CREATE, POLL_BALLOT_SET, "
           "SETTLEMENT_REQUEST, VOTE_RELEASE (1.16, rule version 7)"),
          (0x060B, 0x060B, A, "P61", "DECISION_EXPORT_SET (Decision "
           "export)"),
          (0x060C, 0x060C, A, "P61", "SUBMISSION_EDIT (Submission edits, "
           "rule version 17)"),
          (0x0610, 0x0611, A, "P40", "DECISION_CREATE, DECISION_ARCHIVE"),
          (0x0701, 0x0702, A, "P40 P61", "RATING_SET, MIXED_REQUEST (D272)"),
          (0x0801, 0x0804, A, "P61", "PTDH_GRANT, PTDH_REVOKE, "
           "PTDH_END_SET, PTDH_RATE (proxy TDH, rule version 10; xTDH's "
           "block, which proxy TDH replaces)"),
          (0x0805, 0x080F, R, "P61", "Proxy TDH, later"),
          (0x0901, 0x0901, A, "P40", "BALANCE_TRANSFER"),
          (0x0902, 0x0903, A, "P61", "PAYOUT_SET, PENDING_CLAIM"),
          (0x0904, 0x0905, A, "P61", "AWARD_DELIVERY_SET, AWARD_CLAIM"),
          (0x0906, 0x0906, A, "P61", "SPEND_ALLOWANCE_SET"),
          (0x0907, 0x0907, A, "P61", "SPEND_ALLOWANCE_REVOKE"),
          (0x0908, 0x0908, A, "P61", "ALLOWANCE_TRANSFER"),
          (0x0909, 0x0909, A, "P61", "BATCH_TRANSFER (batch payments)"),
          (0x090A, 0x090F, R, "P61", "Money, awards and payouts, later "
           "rule versions"),
          (0x0A01, 0x0A02, A, "P40", "FEE_SPONSOR_SET, FEE_SPONSOR_REVOKE"),
          (0x0B01, 0x0B05, A, "P61", "ESCROW_CREATE, ESCROW_FUND, "
           "ESCROW_RELEASE, ESCROW_REFUND, ESCROW_CANCEL (escrow, rule "
           "version 11)"),
          (0x0B06, 0x0B06, A, "P61", "HASHLOCK_CREATE"),
          (0x0B07, 0x0B07, A, "P61", "HASHLOCK_CLAIM"),
          (0x0B08, 0x0B08, A, "P61", "HASHLOCK_REFUND"),
          (0x0B09, 0x0B0F, R, "P40", "Escrow, later: hash locks and other templates"),
          (0x0B10, 0x0B10, A, "STREAMS", "STANDING_OPEN"),
          (0x0B11, 0x0B11, A, "STREAMS", "STANDING_TOPUP"),
          (0x0B12, 0x0B12, A, "STREAMS", "STANDING_STOP"),
          (0x0B13, 0x0B13, A, "STREAMS", "STANDING_JOIN"),
          (0x0B14, 0x0B14, A, "STREAMS", "STORE_PROVE"),
          (0x0B15, 0x0B15, A, "STREAMS", "STANDING_CLAIM"),
          (0x0B16, 0x0B16, A, "STREAMS", "STANDING_LEAVE"),
          (0x0B17, 0x0B17, A, "STREAMS", "STORE_CREATE"),
          (0x0B18, 0x0B18, A, "STREAMS", "STORE_MOVE"),
          (0x0B19, 0x0B19, A, "STREAMS", "STORE_FOLLOW"),
          (0x0B1A, 0x0B3F, R, "STREAMS", "Streams and storage, later"),
          (0x0BF0, 0x0BF0, PR, "STREAMS", "STREAM_ATTEST_SIGN, a "
           "pseudo-operation"),
          (0x0C01, 0x0C04, A, "P40", "VALIDATOR_ENROLL, "
           "VALIDATOR_CONFIGURE, VALIDATOR_EXIT, MISBEHAVIOR_SUBMIT"),
          (0x0C05, 0x0C06, R, "P40", "UPGRADE_SIGNAL, PARTICIPATION_PROOF "
           "(validator-message kinds)"),
          (0x0C07, 0x0C1F, R, "P61", "Later consensus objects and "
           "validator messages (section 8)"),
          (0x0D01, 0x0D02, A, "P40 P61", "EXTERNAL_CHECKPOINT_SUBMIT, "
           "EXTERNAL_INPUT_SUBMIT; P40's names, defined at opVersion 1 by "
           "P61 for rule version 13 (Reading Ethereum by proof)"),
          (0x0D03, 0x0D05, A, "P49", "ETH_CALL_APPROVE, ETH_LANE_VOID, "
           "ETH_LIMIT_LOWER (NETWORK proposal only)"),
          (0x0D06, 0x0D06, R, "P49", "RELEASE_ISSUE (held)"),
          (0x0D07, 0x0D07, A, "P49", "ETH_REGISTER_END (NETWORK proposal only)"),
          (0x0D08, 0x0D08, A, "P61", "MAIN_STAGE_SET (the network "
           "account; only a NETWORK proposal's action)"),
          (0x0D09, 0x0D0C, A, "P61", "DECISION_EXPORT, DELIVERY_JOB_FUND, "
           "DELIVERY_FEE_CLAIM, DELIVERY_JOB_SETTLE (export and delivery jobs)"),
          (0x0D0D, 0x0D1F, R, "P49", "Export and execution: "
           "EXECUTION_RECEIPT_IMPORT, EXPIRY_PROOF"),
          (0x0D20, 0x0D20, A, "P49", "OUTBOUND_AUTHORIZE (NETWORK proposal only)"),
          (0x0E01, 0x0E02, A, "P40", "PROTOCOL_UPGRADE_SCHEDULE, "
           "PROTOCOL_UPGRADE_CANCEL"),
          (0x0F01, 0x0F02, A, "P40", "BLOCK_CONTEXT, ETH_UPDATE: "
           "system-transaction kinds"),
          (0x0F03, 0x0F03, R, "P40", "PQ_ATTEST, only under K5"),
          (0x0F04, 0x0F0F, R, "P40", "Further system-transaction kinds"),
          (0x0F11, 0x0F1D, A, "P40", "Transitions, also the work-cursor "
           "kinds: TDH_DAILY_APPLY to XTDH_CAPACITY_APPLY"),
          (0x0F1E, 0x0F1F, R, "P40", "Further transitions"),
          (0x0F20, 0x0F20, PR, "CHAMPIONS", "CHAMPION_APPLY (no automatic debit)"),
          (0x0F21, 0x0F21, R, "CHAMPIONS", "Held queue number"),
          (0x0F22, 0x0F22, PR, "CHAMPIONS", "LOAN_LAPSE (superseded by D273)"),
          (0x0F23, 0x0F23, A, "CHAMPIONS", "FREEZE_LAPSE"),
          (0x0F24, 0x0F24, PR, "CHAMPIONS", "CHAMPION_MODEL_APPLY (moved from 0x0F3F)"),
          (0x0F25, 0x0F2F, R, "CHAMPIONS", "Champions' later queue items"),
          (0x0F31, 0x0F37, A, "P40", "Queue items GRANT_END to OCCURRENCE"),
          (0x0F38, 0x0F38, A, "AI", "Queue item AI_CHANNEL_SETTLE (paid "
           "channels, rule version 15)"),
          (0x0F39, 0x0F39, A, "AI", "AI_AUDIT_ROUND"),
          (0x0F3A, 0x0F3A, A, "AI", "AI_BOND_RELEASE"),
          (0x0F3B, 0x0F3B, A, "AI", "AI_DEPOSIT_SETTLE"),
          (0x0F3C, 0x0F3F, A, "P61", "Queue items PENDING_EXPIRE, "
           "PROPOSAL_END, PROPOSAL_PURGE, KEEP_DUE"),
          (0x0F40, 0x0F40, A, "P61", "Queue item ESCROW_END (escrow, "
           "rule version 11)"),
          (0x0F41, 0x0F41, A, "P61", "Queue item HOLD_END (delayed large "
           "payments, rule version 17)"),
          (0x0F42, 0x0F42, R, "P61 GROUPS", "P61's and identity groups' next queue items; 0x0F42 APPROVAL_SWEEP with the approvals line"),
          (0x0F43, 0x0F43, A, "P61", "HASHLOCK_END"),
          (0x0F44, 0x0F44, A, "P61", "Queue item APPROVAL_PROVEN_END (6529 "
           "Approvals v2 on Ethereum, rule version 18)"),
          (0x0F45, 0x0F45, A, "P61", "Queue item CONTROL_DUE (the "
           "identity control rule, rule version 11)"),
          (0x0F46, 0x0F46, A, "P61", "ALLOWANCE_END"),
          (0x0F47, 0x0F47, A, "P61", "Queue item POLICY_DUE (a contract "
           "wallet's delegate, rule version 19)"),
          (0x0F48, 0x0F48, A, "STREAMS", "STANDING_CLOSE"),
          (0x0F49, 0x0F49, A, "STREAMS", "STANDING_PURGE"),
          (0x0F4A, 0x0F4F, R, "STREAMS", "Streams' later queue items"),
          (0x0F50, 0x0F50, A, "AI", "ANCHOR_EXPIRE"),
          (0x0F51, 0x0F52, R, "AI", "6529 AI's later queue items"),
          (0x0F53, 0x0F53, A, "P61", "AI_TICKET_EXPIRE"),
          (0x0F54, 0x0F54, A, "AI", "CHANNEL_REQUEST_EXPIRE (trial name)"),
          (0x0F55, 0x0F5F, R, "AI", "6529 AI's later queue items"),
          (0x0F60, 0x0F6F, R, "ORGS", "Organizations' queue items"),
          (0x0F70, 0x0F77, R, "BRIDGE P49", "Bridge and export queue "
           "items"),
          (0x0F78, 0x0F78, A, "P61", "OUTBOX_END, queue item (outbox)"),
          (0x0F79, 0x0F79, A, "P61", "DELIVERY_JOB_END, queue item "
           "(export and delivery jobs)"),
          (0x0F7A, 0x0F7F, R, "BRIDGE P49", "Bridge and export queue "
           "items"),
          (0x0F80, 0x0F80, A, "P61", "ETH_PROOF_END, queue item (Reading "
           "Ethereum by proof, rule version 13)"),
          (0x0F81, 0x0F85, F, "-", "Queue items and transitions of later "
           "features"),
          (0x0F86, 0x0F86, A, "P61", "RECEIPT_END (the 6529 NFT, rule "
           "version 12)"),
          (0x0F87, 0x0F87, A, "P61", "Queue item ORDER_END (the 6529 NFT "
           "market, rule version 14)"),
          (0x0F88, 0x0F89, A, "ASSETS", "AUCTION_END, SALE_BID_END"),
          (0x0F8A, 0x0F8A, R, "ASSETS", "ORDER_MARK_END (deferred)"),
          (0x0F8B, 0x0F8E, A, "ASSETS", "SEALED_END, SEALED_BID_END, BASKET_END, "
           "MATCH_OFFER_END"),
          (0x0F8F, 0x0F8F, R, "ASSETS", "Later NFT queue item"),
          (0x0F90, 0x0FEF, F, "-", "Queue items and transitions of later "
           "features"),
          (0x0FF0, 0x0FFF, N, "-", "Module 0x0F has no pseudo-operations"),
          (0x1001, 0x1002, A, "AI", "MODEL_REGISTER, MODEL_WITHDRAW "
           "(model list, rule version 12)"),
          (0x1003, 0x1003, PR, "AI", "0x1003, unnamed (6529 AI spec 3.2 to "
           "3.13)"),
          (0x1004, 0x1005, A, "AI", "PROVIDER_REGISTER, PROVIDER_UPDATE "
           "(1.17, rule version 10)"),
          (0x1006, 0x1006, A, "AI", "PROVIDER_BOND_ADD"),
          (0x1007, 0x1007, A, "AI", "PROVIDER_EXIT"),
          (0x1008, 0x1008, A, "AI", "PROVIDER_BOND_WITHDRAW"),
          (0x1009, 0x1009, A, "AI", "SERVING_GRANT (1.17, rule version 10)"),
          (0x100A, 0x100F, PR, "AI", "The later operations before "
           "CHANNEL_OPEN (6529 AI spec 3.2 to 3.13)"),
          (0x1010, 0x1010, A, "AI", "CHANNEL_OPEN (paid channels, rule "
           "version 15)"),
          (0x1011, 0x1011, A, "AI", "CHANNEL_TOPUP"),
          (0x1012, 0x1013, A, "AI", "CHANNEL_CLAIM, CHANNEL_CLOSE_COOP (paid "
           "channels, rule version 15)"),
          (0x1014, 0x1014, A, "AI", "CHANNEL_CLOSE_START"),
          (0x1015, 0x1015, A, "AI", "CHANNEL_REQUEST_POST (reserved)"),
          (0x1016, 0x1016, A, "AI", "PAY_KEYS_UPDATE"),
          (0x1017, 0x1017, PR, "AI", "Later AI operations"),
          (0x1018, 0x1018, A, "AI", "DEPOSIT_FUND"),
          (0x1019, 0x1019, A, "AI", "DEPOSIT_UNLOCK"),
          (0x101A, 0x101A, A, "AI", "DEPOSIT_WITHDRAW"),
          (0x101B, 0x101B, A, "AI", "TICKET_REDEEM"),
          (0x101C, 0x101F, PR, "AI", "Later AI operations before ANCHOR_POST"),
          (0x1020, 0x1020, A, "AI P61", "ANCHOR_POST (namespace 3 Champion records only under D275, all other forms reserved)"),
          (0x1021, 0x102F, PR, "AI", "Later AI operations"),
          (0x1030, 0x1032, A, "AI", "AUDIT_CHALLENGE, AUDIT_RESPONSE, AUDIT_VERDICT"),
          (0x1033, 0x1033, R, "AI", "AUDIT_APPEAL (excluded by D270)"),
          (0x1034, 0x1038, A, "AI", "FAULT_SUBMIT, AUDITOR_JOIN, AUDITOR_UPDATE, "
           "COMMITMENT_REGISTER, COMMITMENT_RETIRE"),
          (0x1039, 0x10EF, R, "AI", "6529 AI's later operations"),
          (0x10F0, 0x10F2, PR, "AI", "AI_PAY_SIGN, AI_TICKET_SIGN, "
           "AI_IDENTIFY: pseudo-operations"),
          (0x10F3, 0x10FF, R, "AI", "6529 AI's later pseudo-operations"),
          (0x1101, 0x1101, A, "P61 CHAMPIONS", "CHAMPION_CREATE "
           "(Founder-run champions, rule version 17)"),
          (0x1102, 0x1102, R, "CHAMPIONS", "(Held for commitments)"),
          (0x1103, 0x1103, A, "CHAMPIONS", "CHAMPION_ACT (versions 3 and 4)"),
          (0x1104, 0x1105, PR, "CHAMPIONS", "CHAMPION_CHALLENGE, CHAMPION_CHALLENGE_RESOLVE"),
          (0x1106, 0x1107, A, "CHAMPIONS", "CHARTER_AMEND, CONSTITUTION_AMEND"),
          (0x1108, 0x1108, A, "CHAMPIONS", "FOUNDER_RESIGN"),
          (0x1109, 0x1109, R, "CHAMPIONS", "PROXY_TDH_SET (withdrawn under D273, use ordinary Proxy TDH)"),
          (0x110A, 0x110A, A, "CHAMPIONS", "RUNNER_OPT_IN"),
          (0x110B, 0x110B, A, "CHAMPIONS", "WATCHER_REGISTER"),
          (0x110C, 0x110C, A, "CHAMPIONS", "EXECUTOR_REGISTER"),
          (0x110D, 0x110D, A, "CHAMPIONS", "MANDATE_SET (version 2)"),
          (0x110E, 0x110F, A, "CHAMPIONS", "FREEZE_APPLY, FREEZE_LIFT"),
          (0x1110, 0x1110, A, "CHAMPIONS", "CHAMPION_DISSOLVE"),
          (0x1111, 0x1111, R, "CHAMPIONS", "JURY_RULING_APPLY (excluded by D270)"),
          (0x1112, 0x1113, A, "CHAMPIONS", "KEY_COMMITTEE_RESHARE, CHAMPION_VOTE (ordinary inclusion under D274 and D278)"),
          (0x1114, 0x1114, A, "CHAMPIONS", "CHAMPION_FINDING (D276 and D277)"),
          (0x1115, 0x1133, R, "CHAMPIONS", "Later Champion operations and pseudo-operations"),
          (0x1134, 0x1135, A, "P61", "STORE_ROOT_SET, CHAMPION_UPDATE "
           "(Founder-run champions, rule version 17)"),
          (0x1136, 0x1137, A, "P61", "CHAMPION_LIST, CHAMPION_RELEASE "
           "(Champion key creation on the chain, rule version 18)"),
          (0x1138, 0x11FF, R, "CHAMPIONS", "Champions' later operations "
           "and pseudo-operations"),
          (0x1201, 0x12FF, R, "ORGS", "ORG_CREATE, ORG_ACTIVATE, "
           "ORG_RULE_REPLACE, ORG_JOIN, MEMBERSHIP_ROOT_SUBMIT, "
           "MEMBERSHIP_CLAIM, DELEGATE_SET, IDENTITY_LINK and the rest of "
           "P43"),
          (0x1301, 0x1302, A, "P61", "BRIDGE_LOCK, BRIDGE_BURN (bridge)"),
          (0x1303, 0x1303, R, "BRIDGE", "BRIDGE_CLAIM: held, not opened; "
           "deposits arrive as events"),
          (0x1304, 0x1304, A, "P61", "BRIDGE_REFUND (bridge)"),
          (0x1305, 0x1306, A, "BRIDGE", "BRIDGE_LINE_SET, BRIDGE_LINE_MOVE (NETWORK "
           "proposal only)"),
          (0x1307, 0x13FF, R, "BRIDGE", "Bridge, later"),
          (0x1401, 0x1403, A, "P61", "ASSET_CREATE, ASSET_MINT, "
           "ASSET_BURN (created assets, rule version 12)"),
          (0x1404, 0x1404, A, "P61", "ASSET_CONFIGURE"),
          (0x1405, 0x1405, A, "P61", "COLLECTION_CREATE (the 6529 NFT, "
           "rule version 12)"),
          (0x1406, 0x1406, A, "P61", "POWER_RENOUNCE (the 6529 NFT content "
           "changes, rule version 18)"),
          (0x1407, 0x140A, A, "P61", "WORK_CREATE, NFT_MINT, NFT_TRANSFER, "
           "NFT_BURN (the 6529 NFT, rule version 12)"),
          (0x140B, 0x140B, A, "P61", "CONTENT_SET (the 6529 NFT content "
           "changes, rule version 18)"),
          (0x140C, 0x140E, A, "P61", "ORDER_CREATE, ORDER_CANCEL, "
           "ORDER_FILL (the 6529 NFT market, rule version 14)"),
          (0x140F, 0x140F, R, "ASSETS", "MERGED_CLAIM"),
          (0x1410, 0x1411, A, "P61", "CREATOR_ACCEPT, CLASS_ADD (the 6529 "
           "NFT, rule version 12)"),
          (0x1412, 0x1412, A, "P61", "CLASS_CLOSE"),
          (0x1413, 0x1413, A, "P61", "RECEIPT_ACCEPT (the 6529 NFT, rule "
           "version 12)"),
          (0x1414, 0x1414, A, "P61", "RECEIPT_REFUSE"),
          (0x1415, 0x1415, A, "P61", "POWER_CANCEL (the 6529 NFT content "
           "changes, rule version 18)"),
          (0x1416, 0x1416, A, "P61", "CONTROL_OFFER"),
          (0x1417, 0x1417, A, "P61", "CONTROL_ACCEPT"),
          (0x1418, 0x141F, R, "ASSETS", "The 6529 NFT's other operations, the other ASSET_*"),
          (0x1420, 0x1420, A, "P61", "ORDER_CANCEL_ALL"),
          (0x1421, 0x1421, A, "P61", "BATCH_FILL"),
          (0x1422, 0x1426, A, "ASSETS", "AUCTION_CREATE, AUCTION_BID, "
           "AUCTION_SETTLE, SALE_BID, SALE_SETTLE"),
          (0x1427, 0x1427, A, "P61", "RESALE_LOWER"),
          (0x1428, 0x142F, A, "ASSETS", "SEALED_COMMIT, SEALED_REVEAL, "
           "SEALED_SETTLE, BASKET_CREATE, BASKET_FILL, MATCH_OFFER_CREATE, "
           "MATCH_OFFER_FILL, MARKET_CANCEL"),
          (0x1430, 0x1430, A, "P61", "CONTENT_ACCEPT (the 6529 NFT content "
           "changes, rule version 18)"),
          (0x1431, 0x1431, A, "P61", "STATE_FIRE"),
          (0x1432, 0x1432, A, "P61", "MACHINE_SET"),
          (0x1433, 0x1433, A, "P61", "SCRIPT_SET"),
          (0x1434, 0x1434, A, "P61", "BLOB_PUT"),
          (0x1435, 0x1436, A, "ASSETS", "SEED_TERMS_SET, SEED_FINALIZE"),
          (0x1437, 0x1437, A, "P61", "CONSERVE"),
          (0x1438, 0x1438, A, "P61", "ENDOW_PAY"),
          (0x1439, 0x1439, A, "P61", "ENDOW_DRAW"),
          (0x143A, 0x143A, A, "P61", "ATTEST"),
          (0x143B, 0x143B, A, "P61", "ATTEST_REVOKE"),
          (0x143C, 0x143C, A, "P61", "ATTEST_ACCEPT"),
          (0x143D, 0x143D, A, "P61", "CATALOGUE_SET"),
          (0x143E, 0x143E, A, "P61", "INDIVIDUATE"),
          (0x143F, 0x143F, R, "ASSETS", "The 6529 NFT's other operations, the other ASSET_*"),
          (0x1440, 0x1440, A, "P61", "RIGHT_GRANT"),
          (0x1441, 0x1441, A, "P61", "RIGHT_END"),
          (0x1442, 0x1442, A, "P61", "LOCK"),
          (0x1443, 0x1443, A, "P61", "UNLOCK"),
          (0x1444, 0x1445, R, "ASSETS", "Other NFT operations"),
          (0x1446, 0x1446, A, "P61", "BIND_RELEASE (NF4.4, D192 and D263)"),
          (0x1447, 0x144A, A, "ASSETS", "VAULT_DEPOSIT, VAULT_WITHDRAW, SLOT_EQUIP, "
           "SLOT_REMOVE"),
          (0x144B, 0x144B, A, "P61", "RECIPE_RUN"),
          (0x144C, 0x144C, A, "P61", "COMPOSE_DECLARE"),
          (0x144D, 0x144D, A, "P61", "RECIPE_DECLARE"),
          (0x144E, 0x144E, A, "P61", "CITE"),
          (0x144F, 0x144F, R, "ASSETS", "Later NFT operation"),
          (0x1450, 0x1451, A, "ASSETS", "DISTRIBUTE, DISTRIBUTION_CLAIM"),
          (0x1452, 0x1452, A, "P61", "LIEN_SET"),
          (0x1453, 0x1453, A, "P61", "LIEN_FUND"),
          (0x1454, 0x1454, A, "P61", "LIEN_SETTLE"),
          (0x1455, 0x1455, A, "P61", "LIEN_RELEASE"),
          (0x1456, 0x1456, A, "P61", "APPROVAL_OPEN"),
          (0x1457, 0x1457, A, "P61", "APPROVAL_SIGN"),
          (0x1458, 0x145A, R, "ASSETS", "BATCH_SETTLE, BATCH_CHALLENGE, BATCH_EXIT "
           "(held)"),
          (0x145B, 0x145B, A, "P61", "SETTLEMENT_CLAIM"),
          (0x145C, 0x145F, R, "ASSETS", "Later NFT operations"),
          (0x1460, 0x1461, A, "ASSETS", "EXPORT, RETURN"),
          (0x1462, 0x1463, R, "ASSETS", "IMPORT, RELEASE (held)"),
          (0x1464, 0x1464, A, "P61", "ATTESTOR_SET_CREATE"),
          (0x1465, 0x1465, A, "P61", "CUSTODY_ATTEST"),
          (0x1466, 0x1466, A, "P61", "SEAL_OPEN"),
          (0x1467, 0x1468, A, "ASSETS", "NFT_BRIDGE_OPEN, RECLAIM"),
          (0x1469, 0x14FF, R, "ASSETS", "Later NFT operations"),
          (0x1501, 0x1504, A, "P61", "POOL_CREATE, POOL_ADD_LIQUIDITY, "
           "POOL_REMOVE_LIQUIDITY, POOL_SWAP (pools)"),
          (0x1505, 0x15FF, R, "AMM", "Pools, later"),
          (0x1601, 0x16FF, R, "ZKVOTE", "ZK_BALLOT, ZK_CARRY"),
          (0x1701, 0x17FF, R, "AGENTS", "MANDATE_DELEGATE, "
           "SERVICE_DEPOSIT_OPEN, SERVICE_REDEEM, SERVICE_DEPOSIT_CLOSE"),
          (0x1801, 0x1809, A, "ASSETS", "PARTY_REPLACE, BALLOT_OPEN, BALLOT_VOTE, "
           "FIELDS_SET, FIELD_WRITE, RENEW, RULE_LOWER, EARN_CLAIM, STATE_SETTLE (NF7)"),
          (0x180A, 0x183F, R, "ASSETS", "NF7, later"),
          (0x1840, 0x184B, A, "ASSETS", "REACH_DECLARE, REACH_NARROW, COURT_STOP, "
           "COURT_RELEASE, COURT_RECOVER, RECOVER_TAKE, COURT_PAUSE, COURT_PAY, "
           "COURT_FINDING, REVOKE, FREEZE, STOP_CLEAR (NF8)"),
          (0x184C, 0x187F, R, "ASSETS", "NF8, later"),
          (0x1880, 0x188E, A, "ASSETS", "ACCOUNT_OPEN, ACCOUNT_PAY, ACCOUNT_DRAW, "
           "ACCOUNT_EXIT, ESCROW_OPEN, ESCROW_SUBSCRIBE, ESCROW_MEET, ESCROW_BOND, "
           "ESCROW_DRAW, ESCROW_SETTLE, ESCROW_CLAIM, PAYORDER_SET, PAYORDER_RUN, "
           "LIMIT_CONSENT, LIEN_AUCTION (NF9)"),
          (0x188F, 0x18EF, R, "ASSETS", "NF9, later"),
          (0x1A01, 0x1A02, R, "P61", "RECORD_APPEND, RECORD_CORRECT "
           "(provisional until a use is decided; Messaging devices and "
           "records)"),
          (0x1A03, 0x1AFF, R, "P61", "Records, later"),
      ])

space("systemItem", "System items", 16,
      "The uint16 kind of an item in a block's SYSTEM section (2.4). "
      "P61's SYSTEM section carries the system work P40 3.4 sent as "
      "system transactions, so these kinds are their own space.",
      [
          (0x0000, 0x0000, N, "-", "No item has kind 0"),
          (0x0001, 0x0001, A, "P61", "TDH_DAILY_APPLY (5.3)"),
          (0x0002, 0x0003, R, "P61", "TDH_ATTEST from rule version 5 "
           "(8.10), READY of a later rule version (8.10)"),
          (0x0004, 0x0004, A, "P61", "ETH_HEAD_ATTEST (Ethereum input, "
           "rule version 13)"),
          (0x0005, 0x0005, A, "P61", "ETH_EVENTS (listed contracts on "
           "the Ethereum input)"),
          (0x0006, 0x00FF, R, "P61", "P61's later system items: settles"),
          (0x0100, 0x01FF, R, "AI CHAMPIONS", "6529 AI and champions"),
          (0x0200, 0xFFEF, F, "-", "Later features"),
          (0xFFF0, 0xFFFF, N, "-", "Never assigned; vectors use them as "
           "unknown kinds"),
      ])

space("familyGroup", "Family and schema groups", 8,
      "The high byte of a family ID, which is also its records' schema "
      "ID (P31 4.1), or of a document's top-level schema ID. Index "
      "0x80-0xFF of every group is never a family: P40 3.5 gives it to "
      "object kinds without a family, as 0xmm80-0xmmFF of module mm.",
      [
          (0x00, 0x11, A, "P31", "Meta, identity, keys, capabilities, "
           "groups, waves, decisions, ratings, xTDH, money, sponsorship, "
           "escrow, registration (0x0C, the registration tree), TDH, "
           "Ethereum inputs, outbox, rules, work"),
          (0x12, 0x12, A, "AI", "6529 AI (reserved by P61 first); its "
           "first families from rule version 10 (1.17)"),
          (0x13, 0x13, PR, "P49", "The export view, Ev* families"),
          (0x14, 0x14, PR, "CHAMPIONS", "Champions"),
          (0x15, 0x15, R, "ORGS", "P43's families (P49 4.4 proposed 0x12, "
           "which 6529 AI holds)"),
          (0x16, 0x16, A, "P61", "Bridge and Ethereum assets (bridge)"),
          (0x17, 0x17, R, "ASSETS", "Assets and NFTs"),
          (0x18, 0x18, R, "AMM", "AMM pools"),
          (0x19, 0x19, R, "ZKVOTE", "Anonymous voting"),
          (0x1A, 0x1A, R, "AGENTS", "Agents and service deposits"),
          (0x1B, 0x1B, A, "ASSETS", "NFT governance, court and accounts"),
          (0x1C, 0x1C, A, "P61", "Action records and indices"),
          (0x1D, 0x1D, R, "P61", "Records, provisional: Record 0x1D01 "
           "(Messaging devices and records)"),
          (0x1E, 0x37, F, "-", "26 groups for families of later "
           "features"),
          (0x39, 0x39, A, "P39", "Genesis files, 0x3900 + file number"),
          (0x40, 0x40, A, "P40", "SignedTx, ValidatorMessage, SystemTx"),
          (0x41, 0x41, A, "P61", "Blocks, rule parameters, schedules, "
           "proofs, the identities file (0x411B, rule version 6), the "
           "waves file (0x411D, rule version 7), the handle fixes file "
           "(0x411E, rule version 13)"),
          (0x53, 0x53, PR, "P53", "Validator P2P objects"),
          (0x80, 0xEF, F, "-", "Families once 0x1B-0x37 are used"),
          (0xF0, 0xFF, N, "-", "Never assigned; vectors use them as "
           "unknown families"),
      ])

space("family", "Families within shared groups", 16,
      "Only groups that more than one spec writes are split here; a "
      "group the table above gives one owner is that owner's, indices "
      "0x01-0x7F.",
      [
          (0x0001, 0x0002, A, "P31", "Meta, BlockHash"),
          (0x0003, 0x0005, A, "P61", "NumberCounter, NumberToId, "
           "IdToNumber"),
          (0x0101, 0x0108, A, "P31", "Principal to LegacyId"),
          (0x0109, 0x0113, A, "P61", "AccountPolicy, BoundAt, Proposal, "
           "Approval, BindingScan, ApprovalAt, ProposalCount, Hold, Keep, "
           "Left, MergeWork"),
          (0x0114, 0x0119, A, "P61", "LeftAt, IdentityImport, "
           "XtdhStanding, MembershipLog, MembershipDay, IdentitySwitch "
           "(1.14)"),
          (0x011A, 0x011A, R, "GROUPS", "Identity groups"),
          (0x011B, 0x011C, A, "P61", "MergeDueAt, MergeDueQueue (identity "
           "merges, rule version 10)"),
          (0x011D, 0x011E, A, "P61", "ControlChange, ControlPending (the "
           "identity control rule, rule version 11)"),
          (0x011F, 0x011F, R, "GROUPS", "Identity groups"),
          (0x0120, 0x0122, A, "P61", "Delegation, DelegationByDelegate, "
           "DelegationByCollection (1.14)"),
          (0x0123, 0x0128, R, "GROUPS", "Delegation managers and Ethereum "
           "approvals; 0x0128 EthApprovals with the approvals line"),
          (0x0129, 0x0129, A, "P61", "EthApprovalProven (6529 Approvals v2 "
           "on Ethereum, rule version 18)"),
          (0x012A, 0x012A, A, "P61", "WalletDelegate (a contract wallet's "
           "delegate, rule version 19)"),
          (0x012B, 0x012F, R, "GROUPS", "Delegation managers and Ethereum "
           "approvals"),
          (0x0130, 0x0130, A, "P61", "FeeSpend"),
          (0x0131, 0x0131, A, "P61", "EverydaySpend (passkeys and native "
           "wallets, rule version 9)"),
          (0x0132, 0x0132, A, "P61", "HandleClaimAt (rule version 8's "
           "handle claims)"),
          (0x0133, 0x0133, A, "P61", "HandleTakeBack (identity extras, "
           "rule version 10)"),
          (0x0134, 0x0134, A, "P61", "ValidatorSeat (the identity's "
           "validator seat, rule version 12)"),
          (0x0135, 0x0137, A, "P61", "HeldPayments, MoneySpend, "
           "PendingStarters (delayed large payments, rule version 17)"),
          (0x0138, 0x0138, A, "P61", "PendingTerms (a contract wallet's "
           "delegate, rule version 19)"),
          (0x0139, 0x0139, A, "P61", "CoSpend (co-signing through a "
           "wallet's own rules, rule version 17)"),
          (0x013A, 0x013B, A, "P61", "ProposalAction, ApprovalKeys "
           "(shared account rule changes by proposal, rule version 15)"),
          (0x013C, 0x013C, A, "P61", "HandleFixImport (handle "
           "corrections, rule version 13)"),
          (0x013D, 0x013D, A, "P61", "NetworkVotes (the network "
           "account)"),
          (0x013E, 0x013F, R, "P61", "Shared accounts and policies, "
           "later"),
          (0x0201, 0x0205, A, "P31", "SessionKey to MlsDevice"),
          (0x0301, 0x0301, A, "P31", "Capability"),
          (0x0304, 0x0304, A, "P61", "AuthGrantSeen"),
          (0x0401, 0x0403, A, "P31", "Group, GroupDef, RoleGrant"),
          (0x0404, 0x0404, A, "P61", "GroupMember (1.15, rule version 7)"),
          (0x0405, 0x041F, R, "P61", "Groups, later"),
          (0x0501, 0x050A, A, "P31", "Wave to ProposalEntry"),
          (0x050B, 0x050B, A, "P61", "WavesImport (1.15, rule version 7)"),
          (0x050C, 0x050D, A, "P61", "WaveGroup, GroupMark (private "
           "groups)"),
          (0x050E, 0x050E, A, "P61", "CurationPost (Public posts)"),
          (0x050F, 0x051F, R, "P61", "Waves, later"),
          (0x0601, 0x060D, A, "P31", "Decision to DecisionPolicy"),
          (0x060E, 0x0614, A, "P61", "VoteAt, VoterAt, DecisionEntryAt, "
           "VoteReduce, VoteScan, PollCount, PauseAt (1.16, rule version "
           "7)"),
          (0x0615, 0x0616, A, "P61", "DecisionExport, DecisionExportHead "
           "(Decision export)"),
          (0x0617, 0x0617, A, "P61", "EntryEditedTo (Submission edits, "
           "rule version 17)"),
          (0x0618, 0x061F, R, "P61", "Decisions, later"),
          (0x0701, 0x0705, A, "P31", "Ratings"),
          (0x0706, 0x0709, A, "P61", "RatingAt, RaterAt, RatingScan, "
           "RatingReduce"),
          (0x070A, 0x070A, A, "P61", "RaterCount (1.15, rule version 7)"),
          (0x070B, 0x071F, R, "P61", "Ratings, later"),
          (0x0801, 0x0804, A, "P31", "XtdhSource, XtdhGrant, XtdhTranche, "
           "XtdhCheckpoint"),
          (0x0810, 0x081E, A, "P61", "PtdhScope, PtdhGrant, PtdhGrantAt, "
           "PtdhByGrantee, PtdhOut, PtdhIn, PtdhHolder, PtdhNarrowAt, "
           "PtdhList, PtdhListCount, PtdhGrantorAt, PtdhScan, PtdhReduce, "
           "LentCut, LentCutAt (proxy TDH, rule version 10; the last two "
           "hold P69's lent-cut queue)"),
          (0x0901, 0x0903, A, "P31", "Balance, Asset, SpendAllowance"),
          (0x0904, 0x0907, A, "P61", "Receivable, Pending, PendingCount, "
           "PayoutRoute"),
          (0x0908, 0x0908, R, "P61", "SafeLink (appendix C.1)"),
          (0x0910, 0x0919, A, "P61", "SettleCursor, AwardDay, KeyDay, "
           "KeyDayAt, SettleAccount, SettleAccountAt, Bucket, BucketAt, "
           "Incident (section 7), AwardDelivery (1.13)"),
          (0x091A, 0x091A, A, "P61", "CurrencySwitch (3.6)"),
          (0x091B, 0x091F, A, "P61", "SettleRange, DaySplits, OffRosterAt, "
           "OffRosterAccount, OffRosterWalk (7.5)"),
          (0x0920, 0x0921, A, "P61", "VestEntries, ForfeitEntries (7.4, "
           "rule version 3)"),
          (0x0922, 0x0924, A, "P61", "AttestDay, KeyAttestAt, KeyAttest "
           "(7.2, rule version 5)"),
          (0x0925, 0x0925, A, "P61", "SwitchJobs (3.6's phase 7, delivery "
           "jobs)"),
          (0x0928, 0x0928, A, "P61", "MarkClean (7.5, rule version 13)"),
          (0x0A01, 0x0A05, A, "P31", "Sponsorship (P61's layout from "
           "rule version 11 for 0x0A01 and 0x0A02) and FeeMarket"),
          (0x0A06, 0x0A07, A, "P61", "FeeShare, FeeShares"),
          (0x0B01, 0x0B02, A, "P31", "Escrow (P61's layout from rule "
           "version 11), DeliveryJob (P61 gives its fields: export and "
           "delivery jobs)"),
          (0x0B03, 0x0B03, A, "P61", "HashLock"),
          (0x0B04, 0x0B04, A, "P61", "PersonalLock"),
          (0x0B10, 0x0B10, A, "STREAMS", "StandingPay"),
          (0x0B11, 0x0B11, A, "STREAMS", "Seat"),
          (0x0B12, 0x0B12, A, "STREAMS", "SeatOf"),
          (0x0B13, 0x0B13, A, "STREAMS", "Store"),
          (0x0B14, 0x0B14, A, "STREAMS", "StoreHolding"),
          (0x0B15, 0x0B15, A, "STREAMS", "DaySeeds"),
          (0x0B16, 0x0B16, A, "STREAMS", "SeedCursor"),
          (0x0B17, 0x0B17, A, "STREAMS", "ProvenDay"),
          (0x0B18, 0x0B18, A, "STREAMS", "Participant"),
          (0x0B19, 0x0B19, A, "STREAMS", "ParticipantOf"),
          (0x0B1A, 0x0B1A, A, "P61", "StandingRetirement"),
          (0x0B1B, 0x0B1B, A, "STREAMS", "StoreCreateReceipt"),
          (0x0B1C, 0x0B2F, R, "STREAMS", "Streams and storage, later"),
          (0x0C01, 0x0C08, A, "P31", "Registration families"),
          (0x0C09, 0x0C0A, R, "P31", "EvidenceStage, EvidenceChunk; not yet families"),
          (0x0C10, 0x0C11, A, "P61", "RandaoState, RandaoMix"),
          (0x0C12, 0x0C1A, A, "P61", "ValidatorAuth, KeyAuth, KeyAuthAt, "
           "CandidateAt, RosterScan, Roster, Checkpoint, Participation, "
           "Finality (section 8)"),
          (0x0C1B, 0x0C1C, A, "P61", "FaultDay, FaultRaise (8.5)"),
          (0x0C1D, 0x0C20, A, "P61", "ForeignKey, EvidencePart, StagedAt, "
           "StagedScan: staged evidence (8.5)"),
          (0x0C21, 0x0C21, A, "P61", "AccountKeys (8.1)"),
          (0x0C22, 0x0C23, A, "P61", "LapseSweep, LapseBits (8.1)"),
          (0x0C24, 0x0C24, A, "P61", "AuthSource (8.1, rule version 2)"),
          (0x0C25, 0x0C26, R, "P61", "Consensus objects, later (section "
           "8)"),
          (0x0C27, 0x0C27, A, "P61", "FenceScan (the identity's validator "
           "seat, rule version 12)"),
          (0x0C28, 0x0C28, R, "P61", "Consensus objects, later"),
          (0x0C29, 0x0C29, A, "P61", "RosterHandover (schema 2)"),
          (0x0C2A, 0x0C2F, R, "P61", "Consensus objects, later (section "
           "8)"),
          (0x0D01, 0x0D04, A, "P31", "TDH families; P61 makes 0x0D03 "
           "TdhDay, in place of P31's TdhExport"),
          (0x0D05, 0x0D0C, A, "P61", "TdhTally, TdhHistTally, TdhKeyRoot, "
           "TdhPassed, TdhHistory, TdhRound, TdhKeyAt, TdhClean (8.10, rule "
           "version 5)"),
          (0x0E01, 0x0E05, A, "P31", "EthHeader, EthCycle, EthConsumed, "
           "StepUse, EthInput; P61 gives 0x0E01 and 0x0E05 the catalogue's "
           "fields from rule version 13"),
          (0x0E06, 0x0E06, A, "P61", "EthLine (listed contracts)"),
          (0x0E07, 0x0E0A, A, "P61", "EthStep, EthAccount, EthSlot, EthLog "
           "(Reading Ethereum by proof, rule version 13)"),
          (0x0E0B, 0x0E0B, A, "P61", "EthLineOf (listed contracts)"),
          (0x0E0C, 0x0E10, A, "P61", "EthLeaf, EthTally, EthRound, "
           "EthRootAt, EthClean (rule version 13)"),
          (0x0E11, 0x0E11, A, "P61", "EthDeliver (listed contracts)"),
          (0x0E12, 0x0E7F, R, "P61", "Ethereum input, later"),
          (0x0F01, 0x0F01, A, "P61", "OutboxEntry (outbox; P31's OutboxAction, "
           "never written, with P61's fields)"),
          (0x0F02, 0x0F02, R, "P49", "OutboxLane, the outbox's lanes "
           "(later)"),
          (0x0F03, 0x0F03, A, "P61", "OutboxState (outbox)"),
          (0x0F04, 0x0F04, R, "P49", "ReleaseSlot (later)"),
          (0x0F05, 0x0F05, A, "P61", "OutboxRegister (outbox)"),
          (0x0F06, 0x0F06, A, "P61", "MainStage (the network account)"),
          (0x0F07, 0x0F07, R, "P49", "RegisterEnd"),
          (0x0F08, 0x0F09, A, "P61", "ResultExport, EntryJobs (export and delivery jobs)"),
          (0x0F0A, 0x0F7F, R, "P49", "The outbox's later families"),
          (0x1101, 0x1103, A, "P31", "Queue, QueueItem, WorkCursor"),
          (0x1104, 0x1104, A, "P61", "QueueBucket"),
          (0x1201, 0x1201, A, "AI", "ModelEntry (model list, rule version "
           "12)"),
          (0x1202, 0x1203, A, "AI", "Provider, ServingKey (1.17, rule "
           "version 10)"),
          (0x1204, 0x1204, A, "AI", "Channel (paid channels, rule version "
           "15)"),
          (0x1205, 0x1205, A, "AI", "Anchor (namespace 3 Champion records only)"),
          (0x1206, 0x1207, A, "AI", "ChannelRequest, Audit"),
          (0x1208, 0x1209, PR, "AI", "Later AI records"),
          (0x120A, 0x120A, A, "AI", "Equivocation fault"),
          (0x120B, 0x120C, PR, "AI", "Later AI records"),
          (0x120D, 0x120D, A, "AI", "ProverCommitment"),
          (0x120E, 0x1210, PR, "AI", "Later AI records"),
          (0x1211, 0x1211, A, "AI", "ServingKeyOwner (1.17, rule version "
           "10)"),
          (0x1212, 0x1212, A, "AI", "ChannelCommitment"),
          (0x1213, 0x1213, A, "AI", "WalletCommitment"),
          (0x1214, 0x1214, A, "AI", "PayerConversion"),
          (0x1215, 0x1215, A, "P61", "ProviderBond"),
          (0x1216, 0x1216, A, "P61", "ChannelPayKeys"),
          (0x1217, 0x1217, A, "P61", "PaymentRetireHead"),
          (0x1218, 0x1218, A, "P61", "PaymentRetireLink"),
          (0x1219, 0x1219, A, "P61", "DepositEscrow"),
          (0x121A, 0x121A, A, "P61", "RedeemedTicket"),
          (0x121B, 0x1242, R, "AI", "6529 AI, later"),
          (0x1243, 0x1243, A, "P61", "HaltClock"),
          (0x1244, 0x127F, R, "AI", "6529 AI, later"),
          (0x1301, 0x1308, PR, "P49", "Ev* families"),
          (0x1401, 0x1401, A, "P61", "Champion (Founder-run champions, "
           "rule version 17)"),
          (0x1402, 0x1403, PR, "CHAMPIONS", "CharterVersion to WakeChallenges"),
          (0x1404, 0x1404, A, "CHAMPIONS", "RunnerOptIn"),
          (0x1405, 0x140A, PR, "CHAMPIONS", "CharterVersion to WakeChallenges"),
          (0x140B, 0x140B, A, "CHAMPIONS", "Watcher"),
          (0x140C, 0x140C, A, "CHAMPIONS", "Executor"),
          (0x140D, 0x140D, R, "CHAMPIONS", "Loan (withdrawn under D273)"),
          (0x140E, 0x140E, PR, "CHAMPIONS", "Freeze"),
          (0x140F, 0x140F, A, "CHAMPIONS", "Mandate"),
          (0x1410, 0x1414, PR, "CHAMPIONS", "KeyCommittee to WakeChallenges"),
          (0x1415, 0x1415, R, "CHAMPIONS", "Champions, later"),
          (0x1416, 0x1416, A, "CHAMPIONS", "Finding"),
          (0x1417, 0x1422, R, "CHAMPIONS", "Champions, later"),
          (0x1423, 0x1423, A, "P61", "ChampionStore (Founder-run "
           "champions, rule version 17)"),
          (0x1424, 0x1424, R, "CHAMPIONS", "Champions, later"),
          (0x1425, 0x1426, A, "P61", "ChampionAt, ChampionScan "
           "(Founder-run champions, rule version 17)"),
          (0x1427, 0x1429, A, "P61", "ChampionRelease, ChampionTermKey, "
           "ChampionListLast (Champion key creation on the chain, rule "
           "version 18)"),
          (0x142A, 0x142A, A, "P61", "FounderResignation"),
          (0x142B, 0x147F, R, "CHAMPIONS", "Champions, later"),
          (0x1601, 0x1603, A, "P61", "BridgeLine, BridgeTransfer, "
           "BridgeContract (bridge)"),
          (0x1604, 0x1604, R, "BRIDGE", "Not used: the hold's BridgeCredit"),
          (0x1605, 0x1606, A, "P61", "BridgeState, BridgeSkip (bridge)"),
          (0x1607, 0x1607, R, "BRIDGE", "BridgeEpoch (withdrawn)"),
          (0x1608, 0x1608, A, "BRIDGE", "OutboundAuthorization"),
          (0x1609, 0x167F, R, "BRIDGE", "Bridge, later"),
          (0x1701, 0x1701, A, "P61", "AssetMeta (created assets, rule "
           "version 12)"),
          (0x1702, 0x1704, A, "P61", "Collection, Work, Holding (the 6529 "
           "NFT, rule version 12)"),
          (0x1705, 0x1706, A, "P61", "Order, MakerOrders (the 6529 NFT "
           "market, rule version 14)"),
          (0x1707, 0x170F, R, "ASSETS", "Assets and NFTs, later"),
          (0x1710, 0x1712, A, "P61", "Class, Unit, Covenant (the 6529 NFT, "
           "rule version 12)"),
          (0x1713, 0x1714, A, "P61", "Receipt, ReceiptCount (the 6529 NFT, "
           "rule version 12)"),
          (0x1715, 0x1717, A, "P61", "Split, Owned, OriginalSeal (the 6529 "
           "NFT, rule version 12)"),
          (0x1718, 0x1718, A, "ASSETS", "AwardMint"),
          (0x1719, 0x1719, R, "ASSETS", "ReceiptPair (Assets and NFTs)"),
          (0x171A, 0x171A, A, "P61", "Standing (the 6529 NFT content "
           "changes, rule version 18)"),
          (0x171B, 0x1720, R, "ASSETS", "Assets and NFTs, later"),
          (0x1721, 0x1721, A, "ASSETS", "Auction"),
          (0x1722, 0x1722, A, "P61", "Sale"),
          (0x1723, 0x1723, A, "ASSETS", "SaleBid"),
          (0x1724, 0x1724, A, "P61", "OpenSales"),
          (0x1725, 0x1728, A, "ASSETS", "SealedAuction, SealedBid, Basket, "
           "MatchOffer"),
          (0x1729, 0x172B, A, "P61", "Fill, FillList, FillListAt (the 6529 "
           "NFT market, rule version 14)"),
          (0x172C, 0x172F, R, "ASSETS", "Assets and NFTs, later"),
          (0x1730, 0x1730, A, "P61", "Blob"),
          (0x1731, 0x1731, A, "P61", "BlobChunk"),
          (0x1732, 0x1732, A, "P61", "ScriptSet"),
          (0x1733, 0x1734, A, "ASSETS", "SeedTerms, Seed"),
          (0x1735, 0x1735, A, "P61", "Machine"),
          (0x1736, 0x1737, A, "P61", "ContentVersion, HoldingVersion (the "
           "6529 NFT content changes, rule version 18)"),
          (0x1738, 0x1738, A, "P61", "Count"),
          (0x1739, 0x1739, A, "P61", "Care (the 6529 NFT content changes, "
           "rule version 18)"),
          (0x173A, 0x173A, A, "P61", "ConsEvent"),
          (0x173B, 0x173B, A, "P61", "Attestation"),
          (0x173C, 0x173C, A, "P61", "AttestList"),
          (0x173D, 0x173D, A, "P61", "AttestBy"),
          (0x173E, 0x173E, A, "P61", "Catalogue"),
          (0x173F, 0x173F, A, "P61", "CatalogueAt"),
          (0x1740, 0x1740, A, "P61", "UnitHold"),
          (0x1741, 0x1741, A, "P61", "ClassTerms"),
          (0x1742, 0x1742, A, "P61", "UnitRights"),
          (0x1743, 0x1744, A, "ASSETS", "HoldingBook, Vault"),
          (0x1745, 0x1745, A, "P61", "Compose"),
          (0x1746, 0x1746, A, "P61", "Recipe"),
          (0x1747, 0x1747, A, "P61", "Citations"),
          (0x1748, 0x1748, R, "ASSETS", "Assets and NFTs, later"),
          (0x1749, 0x1749, A, "P61", "WalletPoolCollection"),
          (0x174A, 0x174A, A, "P61", "WalletHoldingBook"),
          (0x174B, 0x174F, R, "ASSETS", "Assets and NFTs, later"),
          (0x1750, 0x1752, A, "ASSETS", "Pot, PotList, PotCount"),
          (0x1753, 0x1753, A, "P61", "Lien"),
          (0x1754, 0x1754, A, "P61", "ResaleApproval"),
          (0x1755, 0x1755, A, "P61", "ResaleApprovalSlot"),
          (0x1756, 0x1756, A, "P61", "LoanObligation"),
          (0x1757, 0x175F, R, "ASSETS", "Assets and NFTs, later"),
          (0x1760, 0x1764, A, "ASSETS", "NftBridge, NftContract, Transit, "
           "Abroad, Arrival"),
          (0x1765, 0x1766, R, "ASSETS", "Assets and NFTs, later"),
          (0x1767, 0x1767, A, "P61", "AttestorSet"),
          (0x1768, 0x1768, A, "P61", "ClassWorld"),
          (0x1769, 0x1769, A, "P61", "Custody"),
          (0x176A, 0x176A, A, "ASSETS", "SentCount"),
          (0x176B, 0x176F, R, "ASSETS", "Assets and NFTs, later"),
          (0x1770, 0x1770, A, "P61", "BlobAt"),
          (0x1771, 0x177F, R, "ASSETS", "Assets and NFTs, later"),
          (0x1801, 0x1805, A, "P61", "Pool, PoolPair, Swap, SwapList, "
           "SwapListAt (pools)"),
          (0x1806, 0x187F, R, "AMM", "Pools, later"),
          (0x1B01, 0x1B06, A, "ASSETS", "WorkTerms, MachineTerms, "
           "ClassLife, UnitTerm, WorkFields, FieldValue"),
          (0x1B07, 0x1B0B, A, "ASSETS", "Ballot, BallotVote, ActSpent, "
           "EarnedMark, VoteBook"),
          (0x1B0C, 0x1B1F, R, "ASSETS", "NF7, later"),
          (0x1B20, 0x1B22, A, "ASSETS", "Reach, UnitStop, HoldingStop"),
          (0x1B23, 0x1B23, R, "ASSETS", "ReachOrder (held)"),
          (0x1B24, 0x1B24, A, "ASSETS", "Finding"),
          (0x1B25, 0x1B25, R, "ASSETS", "AccountStop (held)"),
          (0x1B26, 0x1B27, A, "ASSETS", "DayMark, Narrowing"),
          (0x1B28, 0x1B3F, R, "ASSETS", "NF8, later"),
          (0x1B40, 0x1B45, A, "ASSETS", "Account, WorkEscrow, Stake, "
           "PayOrder, ClassLimits, Minted"),
          (0x1B46, 0x1B4B, A, "ASSETS", "Crossing, PotDates, LienStack, "
           "AccountList, AccountCount, CoverMask"),
          (0x1B4C, 0x1B4C, A, "ASSETS", "LienSale"),
          (0x1B4D, 0x1B4F, A, "ASSETS", "LoanClock, "
           "PendingTransferQuantity, LoanPriorOwner"),
          (0x1B50, 0x1B6F, R, "ASSETS", "NF9, later"),
          (0x1B70, 0x1B7F, R, "ASSETS", "NFT instruments, later"),
          (0x1C01, 0x1C05, A, "ASSETS", "VaultParent, VaultAnchors, "
           "AccountRetirement, SeedRefCount, PotRetirement"),
          (0x1C06, 0x1C07, A, "BRIDGE", "RegisterEnd, HeldRegisters"),
          (0x1C08, 0x1C10, R, "P61", "Later action records"),
          (0x1C11, 0x1C11, R, "ASSETS", "Later action records"),
          (0x1C12, 0x1C12, R, "ASSETS", "Later market records"),
          (0x1C13, 0x1C13, R, "ASSETS", "Later action records"),
          (0x1C14, 0x1C14, R, "ASSETS", "Later market records"),
          (0x1C15, 0x1C18, R, "ASSETS", "Later action records"),
          (0x1C19, 0x1C1A, A, "ASSETS", "FillMinimumHigh, AuctionLotsSetAside"),
          (0x1C1B, 0x1C1F, R, "P61", "Later action records"),
          (0x1C20, 0x1C22, A, "AI", "Auditor, ModelAuditors, VerifyKeyOwner"),
          (0x1C23, 0x1C23, A, "AI", "AuditLock"),
          (0x1C24, 0x1C25, R, "AI", "Later action records"),
          (0x1C26, 0x1C28, A, "AI", "CommitmentIndex, AuditPool, AuditorMisses"),
          (0x1C29, 0x1C2B, A, "AI", "AuditEvidence, WinningPanel, ProviderAuditCounters"),
          (0x1C2C, 0x1C2D, R, "P61", "Later action records"),
          (0x1C2E, 0x1C2E, A, "CHAMPIONS", "ChampionStorageKey"),
          (0x1C2F, 0x1C2F, A, "AI", "ActiveRequestName"),
          (0x1C30, 0x1C7F, R, "P61", "Later action records"),
          (0x1D01, 0x1D01, R, "P61", "Record (provisional until a use is "
           "decided; Messaging devices and records)"),
      ])

space("objectKind", "Object kinds", 16,
      "objectKind in ObjectId, DerivedId and scopes is the family ID of "
      "the record that holds the object, or 0xmm80-0xmmFF of module mm "
      "for an object with no family (P40 3.5). It needs no blocks of its "
      "own; the kinds named so far:",
      [
          (0x0101, 0x0102, A, "P40", "PRINCIPAL, ADDRESS (scopes only)"),
          (0x0106, 0x0106, A, "P61", "STATEMENT (rule version 10)"),
          (0x010B, 0x010B, A, "P61", "PROPOSAL"),
          (0x0113, 0x0113, A, "P61", "MERGE (identity merges, rule version "
           "10)"),
          (0x0301, 0x0301, A, "P40", "CAPABILITY"),
          (0x0401, 0x0401, A, "P40", "GROUP"),
          (0x0501, 0x0501, A, "P40", "WAVE"),
          (0x0504, 0x0504, A, "P61", "CURATION (Curation)"),
          (0x0509, 0x0509, A, "P40", "PRIVATE_GROUP (family "
           "PrivateGroup)"),
          (0x0601, 0x0601, A, "P40", "DECISION"),
          (0x0603, 0x0603, A, "P40", "ENTRY"),
          (0x060A, 0x060A, A, "P40", "RESULT"),
          (0x060B, 0x060B, A, "P61", "POLL (1.16, rule version 7)"),
          (0x0680, 0x0680, A, "P40", "AWARD"),
          (0x0811, 0x0811, A, "P61", "PTDH_GRANT (proxy TDH, rule version "
           "10)"),
          (0x0902, 0x0902, A, "P40", "ASSET"),
          (0x0905, 0x0905, A, "P61", "PENDING"),
          (0x0A01, 0x0A01, A, "P40", "SPONSOR_ALLOWANCE"),
          (0x0B01, 0x0B01, A, "P61", "ESCROW (escrow, rule version 11)"),
          (0x0B03, 0x0B03, A, "P61", "HASHLOCK"),
          (0x0B10, 0x0B10, A, "STREAMS", "STANDING"),
          (0x0B13, 0x0B13, A, "STREAMS", "STORE"),
          (0x1201, 0x1201, A, "AI", "MODEL (model list, rule version "
           "12)"),
          (0x1204, 0x1204, A, "AI", "CHANNEL (paid channels, rule version "
           "15)"),
          (0x1205, 0x1205, PR, "AI", "Later AI objects"),
          (0x1206, 0x1207, A, "AI", "CHANNEL_REQUEST, AUDIT"),
          (0x1208, 0x120B, PR, "AI", "Later AI objects"),
          (0x120D, 0x120D, A, "AI", "PROVER_COMMITMENT"),
          (0x1219, 0x1219, A, "P61", "DEPOSIT"),
          (0x1601, 0x1601, A, "BRIDGE", "BRIDGE_LINE"),
          (0x1702, 0x1703, A, "P61", "COLLECTION, WORK (the 6529 NFT, rule "
           "version 12)"),
          (0x1705, 0x1705, A, "P61", "ORDER (the 6529 NFT market, rule "
           "version 14)"),
          (0x1710, 0x1711, A, "ASSETS", "CLASS, UNIT"),
          (0x1713, 0x1713, A, "P61", "RECEIPT (the 6529 NFT, rule version "
           "12)"),
          (0x1721, 0x1721, A, "ASSETS", "AUCTION"),
          (0x1723, 0x1723, A, "ASSETS", "SALE_BID"),
          (0x1725, 0x1728, A, "ASSETS", "SEALED_AUCTION, SEALED_BID, "
           "BASKET, MATCH_OFFER"),
          (0x1729, 0x1729, A, "P61", "FILL (the 6529 NFT market, rule "
           "version 14)"),
          (0x1739, 0x1739, A, "P61", "CARE"),
          (0x173B, 0x173B, A, "P61", "ATTESTATION"),
          (0x1740, 0x1740, A, "ASSETS", "UNIT_HOLD"),
          (0x1754, 0x1754, A, "P61", "RESALE_APPROVAL"),
          (0x1760, 0x1760, A, "ASSETS", "NFT_BRIDGE"),
          (0x1801, 0x1801, A, "P61", "POOL (pools)"),
          (0x1B07, 0x1B07, A, "ASSETS", "BALLOT"),
          (0x1B20, 0x1B20, A, "ASSETS", "REACH"),
          (0x1B40, 0x1B40, A, "ASSETS", "ACCOUNT"),
          (0x1D01, 0x1D01, R, "P61", "RECORD (provisional; Messaging "
           "devices and records)"),
      ])

space("principalKind", "Principal kinds", 8, "Principal.kind.", [
    (0, 0, N, "-", "Never a principal's kind"),
    (1, 3, A, "P31", "PERSON, SHARED (P31's COMMUNITY, renamed by P61 "
     "1.9), SYSTEM"),
    (4, 4, R, "ORGS", "ORGANIZATION (P43)"),
    (5, 5, A, "CHAMPIONS", "DAEMON"),
    (6, 7, R, "AGENTS", "Agents and AI residents (P46)"),
    (8, 8, A, "P61", "WAVE, an outbox entry's issuer for a wave's "
     "export (export and delivery jobs)"),
    (9, 15, R, "P61", "Later rule versions"),
    (16, 239, F, "-", "Later features"),
    (240, 255, N, "-", "Never assigned; vectors use them"),
])

space("holderKind", "Holder kinds", 8,
      "The Balance key's uint8 holder kind (1.6).", [
          (0, 0, N, "-", "Never a holder kind"),
          (1, 4, A, "P61", "PRINCIPAL, ADDRESS, UNVESTED, FEE_ACCRUAL"),
          (5, 5, A, "P61 STREAMS P40", "ESCROW: an escrow, a stream, a fee allowance's held "
           "balance or a merge's reserve, the holder its id; first a "
           "merge's reserve, the holder its mergeId (P61, identity "
           "merges, rule version 10); escrows and fee allowances "
           "from rule version 11; a held fill's escrow from rule "
           "version 14, the holder its fillId"),
          (6, 6, A, "AI", "BOND"),
          (7, 7, A, "AI", "CHANNEL: a paid channel's money, the holder its "
           "channelId (paid channels, rule version 15)"),
          (8, 9, A, "AI", "PAYER_DEPOSIT, TICKET_RESERVE"),
          (10, 10, PR, "AI", "AUDIT_POOL"),
          (11, 11, A, "P61", "SYSTEM"),
          (12, 13, PR, "AI", "AUDITOR_BOND, CHALLENGE_DEPOSIT"),
          (14, 14, R, "AI", "APPEAL_DEPOSIT (excluded by D270)"),
          (15, 15, A, "P61", "PENDING"),
          (16, 18, PR, "CHAMPIONS", "EXECUTOR_BOND, CHAMPION_CHALLENGE, "
           "RUNNER_STAKE"),
          (19, 20, R, "ORGS", "Treasuries and deposits"),
          (21, 21, A, "P61", "BRIDGE_LOCK: a bridge line's lock (bridge)"),
          (22, 22, R, "BRIDGE", "Not used: the hold's BRIDGE_HOLD"),
          (23, 24, A, "P61", "POOL_RESERVE, POOL_LOCKED (pools)"),
          (25, 26, R, "AGENTS", "Service deposits"),
          (27, 27, A, "P61", "CLAIMABLE: an account's claimable awards "
           "(1.13)"),
          (28, 31, R, "P61", "Later rule versions"),
          (32, 239, F, "-", "Later features"),
          (240, 255, N, "-", "Never assigned; vectors use them"),
      ])

space("keyType", "Key types", 8,
      "The header's and a signature entry's keyType, for keys that sign "
      "transactions. Consensus key codes are their own space (P28 6.1), "
      "below.", [
          (0, 0, N, "-", "Never a key type"),
          (1, 4, A, "P28", "secp256k1, Ed25519, contract wallet, "
           "GROUP_EPOCH"),
          (5, 6, A, "P61 P41 P28", "p256, webauthn_p256: wallet signers "
           "from rule version 9 (P61, passkeys); P41's session keys later "
           "(WM1)"),
          (7, 15, R, "P28 P58", "Post-quantum user keys (P28 7.8); P58's "
           "ML-DSA-65 device key the first"),
          (16, 16, PR, "AI", "PANEL (moved here from 7)"),
          (17, 23, R, "AI CHAMPIONS", "6529 AI and champions, later"),
          (24, 24, A, "P61", "WALLET_DELEGATE: a contract wallet's "
           "delegate (a wallet signer from rule version 19)"),
          (25, 239, F, "-", "Later features"),
          (240, 255, N, "-", "Never assigned; vectors use them"),
      ])

space("consensusKey", "Consensus key codes", 8, "P28 6.1.", [
    (1, 4, A, "P28", "secp256k1eth, secp256k1, ed25519, bls12_381"),
    (5, 5, R, "P28", "ml_dsa_65 (P30 K4, K5)"),
    (6, 15, R, "P28", "Later consensus keys"),
    (16, 255, F, "-", "Later features"),
])

space("signatureRole", "Signature roles", 8,
      "A signature entry's role (1.1).", [
          (0, 0, A, "P40", "SIGNER"),
          (1, 1, A, "P40", "SPONSOR"),
          (2, 2, A, "P61", "COSIGNER: a policy's co-signers (1.9)"),
          (3, 3, R, "P28", "PQ_COSIGNER: P28 7.11's post-quantum pair "
           "(moved here from 2)"),
          (4, 4, A, "P61", "JOINER: IDENTITY_JOIN's joining wallet (1.14)"),
          (5, 5, A, "P61", "MERGE_SOURCE: IDENTITY_MERGE's wallets of the "
           "identity merged (identity merges, rule version 10)"),
          (6, 6, A, "P61", "NEW_SIGNER: a new policy member's key (rule "
           "version 9)"),
          (7, 7, R, "P61", "Later rule versions"),
          (8, 8, A, "P61", "WALLET_COSIGNER: a key of a member wallet, "
           "which names that wallet (co-signing through a wallet's own "
           "rules, rule version 17)"),
          (9, 15, R, "P61", "Later rule versions"),
          (16, 255, F, "-", "Later features"),
      ])

space("ethLineRole", "Listed-line roles", 8,
      "A listed contract's line role (Listed contracts on the Ethereum "
      "input): which handler takes its events. Not a "
      "signature role.", [
          (0, 0, N, "-", "Never a line role"),
          (1, 3, R, "P61", "APPROVALS, GRANTS, EVIDENCE: the catalogue's "
           "part N2, not opened"),
          (4, 6, A, "P61", "ASSET_ESCROW, W6529_GATEWAY, "
           "CONSUMPTION_REGISTER (listed contracts)"),
          (7, 7, R, "P61", "CHECKPOINT_MARK: reserved, read by nothing"),
          (8, 8, A, "P61", "NFT_MIRROR"),
          (9, 63, R, "P61", "Later line roles"),
          (64, 255, N, "-", "Never a line role"),
      ])

space("numberKind", "Number kinds", 8, "1.6's numbers.", [
    (0, 0, N, "-", "Never a number kind"),
    (1, 7, A, "P61", "PRINCIPAL, ASSET, ADDRESS, REP_CATEGORY, "
     "BOUND_ADDRESS, SESSION_KEY, GRANT"),
    (8, 10, A, "P61", "WAVE, DECISION, ENTRY (1.15, 1.16, rule version "
     "7)"),
    (11, 11, A, "AI", "PROVIDER (1.17, rule version 10)"),
    (12, 12, PR, "CHAMPIONS", "CHAMPION"),
    (13, 13, A, "AI", "MODEL (model list, rule version 12)"),
          (0x0E, 0x0E, A, "STREAMS", "STANDING"),
          (0x0F, 0x0F, A, "STREAMS", "STORE"),
    (16, 19, R, "ORGS", "Organizations"),
    (20, 21, A, "P61", "COLLECTION, WORK (the 6529 NFT, rule version "
     "12)"),
    (22, 23, R, "ASSETS", "Assets and NFTs"),
    (24, 27, R, "GROUPS", "Identity groups"),
    (28, 239, F, "-", "Later features"),
    (240, 255, N, "-", "Never assigned; vectors use them"),
])

space("queueId", "Queues", 8, "4.4's queue ids.", [
    (0, 0, N, "-", "Never a queue"),
    (1, 1, A, "P61", "EXPIRY, day buckets"),
          (0x02, 0x02, A, "P61", "AI_DECIDING"),
          (3, 3, A, "CHAMPIONS", "CHAMPION"),
    (4, 4, A, "P61", "MARKET, day buckets (rule version 14)"),
    (5, 15, R, "P61", "Later rule versions"),
          (0x10, 0x10, A, "P61", "AI_RECLAIM"),
          (0x11, 0xEF, F, "-", "Later features"),
    (240, 255, N, "-", "Never assigned"),
])

space("error", "Result codes", 16,
      "P40 4.1's ranges, with the failures of every module m at 0x2000 + "
      "(m << 8) + k, k from 0x01 to 0xFF; 0xmm00 is never a code. In the "
      "shared ranges below 0x2100 and in 0xF0xx, a new code takes the "
      "next free number and is added here.", [
          (0x0000, 0x0000, A, "P40", "OK"),
          (0x0101, 0x0219, A, "P40 P61 P31", "Inadmissible codes "
           "(encoding, authentication, envelope state, mempool, refused "
           "system work); P61 added 0x0212 to 0x0218, and 0x0219 "
           "WALLET_POLICY_UNREADABLE from rule version 12"),
          (0x021A, 0x021B, A, "P61", "KEY_ON_APPROVAL_WALLET, "
           "APPROVAL_ON_KEY_WALLET (6529 Approvals v2 on Ethereum, rule "
           "version 18)"),
          (0x021C, 0x0423, A, "P40 P61 P31", "Inadmissible codes, as "
           "above; P61 added 0x0412 to 0x0423"),
          (0x0424, 0x042A, A, "P61", "ETH_ATTEST_HEAD, ETH_ATTEST_ROUND, "
           "ETH_ATTEST_SIGNER, ETH_ATTEST_SIGNATURE, ETH_ATTEST_NOTHING_NEW, "
           "ETH_ATTEST_ITEMS, ETH_ATTEST_FULL (Ethereum input, rule version "
           "13)"),
          (0x042B, 0x042E, A, "P61", "ETH_EVENTS_HEAD, ETH_EVENTS_FORM, "
           "ETH_EVENTS_LINK, ETH_EVENTS_ITEMS (listed contracts on the "
           "Ethereum input)"),
          (0x042F, 0x0433, A, "P61", "OVER_WINDOW, HOLD_FULL, HOLD_EXISTS, "
           "NOT_A_PAYMENT, NO_SUCH_HOLD (delayed large payments, rule "
           "version 17)"),
          (0x0434, 0x0435, PR, "P61", "ETH_INPUT_INVALID, ETH_INPUT_MISMATCH "
           "(the catalogue's D.4, a block's Ethereum item; no rule version)"),
          (0x0436, 0x04FF, R, "P40 P61 P31", "Inadmissible codes, later: a "
           "new code takes the next free number"),
          (0x0500, 0x0FFF, F, "-", "New inadmissible classes"),
          (0x1001, 0x11FF, A, "P40 P61 P31", "Failed: generic and "
           "external evidence"),
          (0x1200, 0x20FF, F, "-", "New failure classes"),
          (0x2101, 0x2108, A, "P40", "Identity"),
          (0x2109, 0x210C, A, "P61", "IDENTITY_HELD, TDH_NOT_APPLIED, "
           "KEEP_CLOSED, MERGED"),
          (0x210D, 0x2112, A, "P61", "IMPORT_RUNNING, REJOIN_WAIT, "
           "IDENTITY_FULL, LAST_WALLET, NOT_IN_IDENTITY, REMOVE_NOT_SELF "
           "(1.14)"),
          (0x2113, 0x2115, A, "P61", "MERGE_OVER_CAP, MERGE_RUNNING, "
           "MERGE_NOT_ALL_SIGNED (identity merges, rule version 10)"),
          (0x2116, 0x2117, A, "P61", "NOT_SENIOR, CHANGE_LIMIT (the "
           "identity control rule, rule version 11)"),
          (0x2118, 0x2118, A, "P61", "MERGE_TDH_LENT (identity merges, "
           "rule version 10)"),
          (0x2119, 0x2119, R, "GROUPS", "Identity groups"),
          (0x211A, 0x211B, A, "P61", "NOT_DELEGATE, NO_DELEGATE (a "
           "contract wallet's delegate, rule version 19)"),
          (0x211C, 0x211F, R, "GROUPS", "Identity groups"),
          (0x2120, 0x2121, A, "P61", "DELEGATION_ABSENT, NOT_DELEGATOR "
           "(1.14)"),
          (0x2122, 0x2124, A, "P61", "NOT_MANAGER, DELEGATION_TERM, "
           "PRIMARY_NOT_BOUND (rule version 10)"),
          (0x2125, 0x2125, A, "P61", "APPROVER_NOT_COUNTED (6529 Approvals "
           "v2 on Ethereum, rule version 18)"),
          (0x2126, 0x2127, R, "GROUPS", "Delegations and Ethereum "
           "approvals"),
          (0x2128, 0x2128, A, "P61", "APPROVER_SIGNS_BY_KEY (6529 "
           "Approvals v2 on Ethereum, rule version 18)"),
          (0x2129, 0x212F, R, "GROUPS", "Delegations and Ethereum "
           "approvals"),
          (0x2130, 0x2132, A, "P61", "HANDLE_TOO_SHORT, "
           "HANDLE_CLAIM_WAIT, HANDLE_TDH_LOW (rule version 8's handle "
           "claims)"),
          (0x2133, 0x2133, A, "P61", "HANDLE_LEVEL_LOW (rule version 21)"),
          (0x2134, 0x213F, R, "P40", "P24's other identity operations"),
          (0x2201, 0x2204, A, "P40", "Keys and nonces"),
          (0x2205, 0x2205, N, "-", "Held, never assigned: an early 1.9 "
           "draft used it for a threshold above the signers"),
          (0x2206, 0x2211, A, "P61", "Shared accounts and proposal mode "
           "(module 0x01's operations, kept in group 0x22)"),
          (0x2212, 0x2212, A, "P61", "POLICY_ON_MEMBER (passkeys and native "
           "wallets, rule version 9; IDENTITY_EXIT's check 3, rule version "
           "10)"),
          (0x2213, 0x2213, A, "P61", "SEAT_NEEDS_POLICY (the identity's "
           "validator seat, rule version 12)"),
          (0x2214, 0x2214, A, "P61", "APPROVAL_SIGNERS (the network "
           "account)"),
          (0x2215, 0x2215, A, "P61", "APPROVAL_FORM (shared account rule "
           "changes by proposal, rule version 15)"),
          (0x2216, 0x2216, A, "P61", "APPROVAL_NOT_OWN (the network "
           "account)"),
          (0x2217, 0x2217, A, "P61", "KEY_IN_USE (shared account rule "
           "changes by proposal, rule version 15)"),
          (0x2218, 0x2218, A, "P61", "RULE_NEEDS_KEY (a contract wallet's "
           "delegate, rule version 19)"),
          (0x2219, 0x222F, R, "P61", "Shared accounts and policies, "
           "later"),
          (0x2230, 0x2232, A, "P61", "DEVICE_OUTLIVES_KEY, "
           "DEVICE_LIFETIME, DEVICE_WALLET_FIELD (messaging devices)"),
          (0x2233, 0x223F, R, "P58", "MLS devices, later"),
          (0x2301, 0x2306, A, "P40", "Capabilities"),
          (0x2401, 0x2402, A, "P40", "Groups and roles"),
          (0x2501, 0x2506, A, "P40", "Waves"),
          (0x2507, 0x2507, A, "P61", "WAVES_IMPORT_RUNNING (1.15, rule "
           "version 7)"),
          (0x2508, 0x2508, A, "P61", "CURATION_CLOSED (Curation)"),
          (0x2509, 0x250F, R, "P61", "Waves, later"),
          (0x2510, 0x2521, A, "P61", "PRIVATE_GROUP_ABSENT, "
           "PRIVATE_GROUP_RESTARTED, WAVE_HAS_GROUP, EPOCH_MISMATCH, "
           "REF_SLOT_STALE, COMMIT_WINDOW_FULL, PROPOSAL_INDEX, "
           "REPAIR_TARGET, REPAIR_NOT_ALLOWED, GROUP_RATE, KEY_SOURCE, "
           "GROUP_DAY_CAP, GROUP_PAYER_INACTIVE, GROUP_CAP_ASSET, "
           "GROUP_NOT_PUBLIC, JOINER_NOT_READER, REWIND_TOO_DEEP, "
           "GROUP_PAY_ENDED (private groups)"),
          (0x2522, 0x252F, R, "P58", "Private groups and key epochs, "
           "later"),
          (0x2601, 0x2616, A, "P40", "Decisions"),
          (0x2617, 0x261C, A, "P61", "POLL_CLOSED, POLL_CHOICES, "
           "POLL_NOT_ELIGIBLE, POLL_LIMIT, RESULT_NOT_DUE, "
           "VOTES_REDUCING (1.16, rule version 7)"),
          (0x261D, 0x261D, R, "P61", "Decisions, later"),
          (0x261E, 0x261E, A, "P61", "EDIT_WINDOW_CLOSED (Submission "
           "edits, rule version 17)"),
          (0x261F, 0x262F, R, "P61", "Decisions, later"),
          (0x2701, 0x2704, A, "P40", "Ratings"),
          (0x2705, 0x2705, A, "P61", "REDUCTION_UNDER_WAY"),
          (0x2801, 0x2814, A, "P61", "PTDH_CAP, PTDH_GRANT_ABSENT, "
           "PTDH_NOT_GRANTEE, PTDH_OUT_OF_SCOPE, PTDH_LAPSED, "
           "PTDH_GRANT_USED, PTDH_NOT_LIVE, PTDH_NOT_PARTY, "
           "PTDH_SCOPE_TARGET, PTDH_SCOPE_OVERLAP, PTDH_TOO_MANY, "
           "PTDH_END_DAY, PTDH_SELF_GRANT, PTDH_GRANTEE_KIND, "
           "PTDH_REDUCTION_UNDER_WAY, PTDH_RATING_NOT_OURS, "
           "PTDH_VOTES_NOT_OPEN, PTDH_CAP_REP, PTDH_CAP_NIC, "
           "PTDH_CAP_WAVE_REP (proxy TDH, rule version 10)"),
          (0x2815, 0x283F, R, "P61", "Proxy TDH, later"),
          (0x2901, 0x2901, A, "P40", "SELF_TRANSFER (money)"),
          (0x2902, 0x2907, A, "P61", "PENDING_LIMIT, NOT_PENDING_RECIPIENT, "
           "PAYOUT_CYCLE, PAYOUT_KEY_NOT_OWN, PENDING_TOO_SMALL, "
           "CLAIM_CREDITS_EXCEEDED"),
          (0x2908, 0x2908, A, "P61", "SPEND_ALLOWANCE_EXPIRED"),
          (0x2909, 0x2909, A, "P61", "SPEND_ALLOWANCE_EXCEEDED"),
          (0x290A, 0x290A, R, "P61", "Money, awards and payouts, later"),
          (0x290B, 0x290B, A, "P61", "SPEND_ALLOWANCE_EXTENDED"),
          (0x290C, 0x290C, A, "P61", "SPEND_ALLOWANCE_LIMIT"),
          (0x290D, 0x290D, A, "P61", "TEST_ASSET_TRANSFER (created "
           "assets, rule version 12)"),
          (0x290E, 0x290E, A, "P61", "SIGNED_BEFORE_HOLD (held transfers, "
           "rule version 11)"),
          (0x290F, 0x292F, R, "P61", "Money, awards and payouts, later"),
          (0x2A01, 0x2A01, A, "P40", "ALLOWANCE_NOT_LIVE (sponsorship)"),
          (0x2B01, 0x2B07, A, "P61", "ESCROW_TERMINAL, OVERBOOKED, "
           "ESCROW_NOT_FUNDED, ESCROW_NOT_DUE, ESCROW_CONDITION_UNMET, "
           "ESCROW_PAST_DEADLINE, ESCROW_ASSET_RETIRED (escrow, rule "
           "version 11)"),
          (0x2B08, 0x2B08, A, "P61", "HASHLOCK_NOT_RECIPIENT"),
          (0x2B09, 0x2B09, A, "P61", "HASHLOCK_CLOSED"),
          (0x2B0A, 0x2B0A, A, "P61", "HASHLOCK_PREIMAGE"),
          (0x2B0B, 0x2B0B, A, "P61", "HASHLOCK_NOT_DUE"),
          (0x2B0C, 0x2B0C, A, "P61", "HASHLOCK_ASSET"),
          (0x2B0D, 0x2B0F, R, "P40", "Escrow, later: hash locks (0x2B08-0x2B0D)"),
          (0x2B10, 0x2B10, A, "STREAMS", "STANDING_FIELD"),
          (0x2B11, 0x2B11, A, "STREAMS", "CONDITION_INVALID"),
          (0x2B12, 0x2B12, A, "STREAMS", "STORE_INVALID"),
          (0x2B13, 0x2B13, A, "STREAMS", "STANDING_LIMIT"),
          (0x2B14, 0x2B14, A, "STREAMS", "STANDING_STATE"),
          (0x2B15, 0x2B15, A, "STREAMS", "SEAT_TAKEN"),
          (0x2B16, 0x2B16, A, "STREAMS", "ALREADY_IN"),
          (0x2B17, 0x2B17, A, "STREAMS", "CONDITION_FALSE"),
          (0x2B18, 0x2B18, A, "STREAMS", "PROOF_INVALID"),
          (0x2B19, 0x2B19, A, "STREAMS", "NOT_DUE"),
          (0x2B1A, 0x2B1A, A, "STREAMS", "HOLDING_LAPSED"),
          (0x2B1B, 0x2B1C, PR, "STREAMS", "Streams and storage"),
          (0x2B1D, 0x2B1D, A, "STREAMS", "MOVE_TOO_SOON"),
          (0x2B1E, 0x2B1E, A, "STREAMS", "ATTESTATION_INVALID"),
          (0x2B1F, 0x2B1F, PR, "STREAMS", "NOT_FUNDER"),
          (0x2B20, 0x2B20, A, "STREAMS", "VERSION_MISMATCH"),
          (0x2B21, 0x2B21, A, "STREAMS", "SERVING_REQUIRED"),
          (0x2B22, 0x2B22, A, "STREAMS", "NOT_PARTICIPANT"),
          (0x2B23, 0x2B25, A, "STREAMS", "FOLLOW_MISMATCH, LEAF_CHAIN, "
           "LEAF_NOT_ROOTED"),
          (0x2B26, 0x2B26, A, "STREAMS", "LEAF_NOT_SIGNED"),
          (0x2B27, 0x2B27, R, "STREAMS", "WAKE_CHALLENGED (held)"),
          (0x2B28, 0x2B28, A, "P61", "STORE_CLOSED"),
          (0x2B29, 0x2B29, A, "P61", "NOT_SETTLED"),
          (0x2B2A, 0x2B2A, A, "P61", "STANDING_ASSET_RETIRED"),
          (0x2B2B, 0x2B2B, A, "P61", "SEAT_FREE"),
          (0x2B2C, 0x2B2C, A, "P61", "REVEAL_BUDGET"),
          (0x2B2D, 0x2B2D, A, "P61", "STORE_IN_USE"),
          (0x2B2E, 0x2B2E, A, "STREAMS", "LEAF_FROZEN"),
          (0x2B2F, 0x2B4F, R, "STREAMS", "Streams and storage, later"),
          (0x2C01, 0x2C04, A, "P40", "Validators"),
          (0x2C05, 0x2C0C, A, "P61", "VOTE_WINDOW, VOTE_CHECKPOINTS, "
           "VOTE_ROSTER, VOTE_COUNTS, VOTE_REPEATED, VOTE_SIGNATURE, "
           "NOT_PROPOSER, RANDAO_REVEAL (2.8, 8.2, 8.3)"),
          (0x2C0D, 0x2C0F, R, "P61", "Votes and proposers, later"),
          (0x2C10, 0x2C1A, A, "P61", "AUTH_KIND, AUTH_KEYS, AUTH_POP, "
           "AUTH_ACCOUNT, AUTH_VERSION, AUTH_DAY, AUTH_NO_TDH, KEY_NAMED, "
           "KEY_CHANGED, AUTH_GRANT_SEEN, KEY_BARRED (8.1, 8.5)"),
          (0x2C1B, 0x2C1B, A, "P61", "AUTH_LIST_FULL (8.1)"),
          (0x2C1C, 0x2C1F, A, "P61", "AUTH_GRANT_CLOSED, REJOIN_DAY, "
           "REJOIN_KEY, REJOIN_NOT_DUE (8.1, rule version 2)"),
          (0x2C20, 0x2C26, A, "P61", "FAULT_KIND, PROPOSAL_FORM, "
           "PROPOSAL_SIGNATURE, STAGED_FORM, STAGED_HELD, DESC_INCOMPLETE, "
           "STAGED_LIMIT (8.5)"),
          (0x2C27, 0x2C28, A, "P61", "GENESIS_FILES, AUTH_REF_BLOCK (8.1)"),
          (0x2C29, 0x2C29, A, "P61", "AUTH_KEY_FENCED (the identity's "
           "validator seat, rule version 12)"),
          (0x2C2A, 0x2C2A, A, "P61", "AUTH_VERSION_FAR (a contract wallet's "
           "delegate, rule version 19)"),
          (0x2C2B, 0x2C3F, R, "P61", "Consensus objects, later (section "
           "8)"),
          (0x2D01, 0x2D01, A, "P61", "OUTBOX_FULL (outbox)"),
          (0x2D02, 0x2D05, A, "P49", "OUTBOX_WINDOW, LANE_SEQ, "
           "VOID_TARGET, NOTICE_TOO_SHORT"),
          (0x2D06, 0x2D07, R, "P49", "Outbox and export"),
          (0x2D08, 0x2D08, A, "P61", "REGISTER_NOT_LIVE (outbox)"),
          (0x2D09, 0x2D09, A, "P61", "ACTION_OUT_OF_BOUNDS (the "
           "catalogue's N3; shared account rule changes by proposal, rule "
           "version 15)"),
          (0x2D0A, 0x2D0B, A, "P49", "REGISTER_ENDING, REGISTER_IN_USE"),
          (0x2D0C, 0x2D0C, A, "P61", "DESIGNATION_SAME (the network "
           "account)"),
          (0x2D0D, 0x2D0D, A, "P49", "NO_END_DECIDED"),
          (0x2D0E, 0x2D17, A, "P61", "EXPORT_NOT_SET to ENTRY_CLOSED (export and delivery jobs)"),
          (0x2D18, 0x2D3F, R, "P49", "Outbox and export"),
          (0x2D40, 0x2D40, A, "P61", "ETH_FORMAT_UNKNOWN (Reading Ethereum "
           "by proof, rule version 13)"),
          (0x2D41, 0x2D41, A, "P61", "ETH_LINE_STATE (listed contracts)"),
          (0x2D42, 0x2D5F, R, "P61", "Ethereum input and proofs, later"),
          (0x2E01, 0x2E05, A, "P40", "Protocol change"),
          (0x2F00, 0x2FFF, N, "-", "Module 0x0F: system work has no "
           "transaction results"),
          (0x3001, 0x3002, PR, "AI", "6529 AI"),
          (0x3003, 0x3005, A, "AI", "CID_FORM, MODEL_UNKNOWN, PROOF_KIND"),
          (0x3006, 0x3007, PR, "AI", "6529 AI"),
          (0x3008, 0x3008, A, "AI", "SERVING_KEY (1.17, rule version 10)"),
          (0x3009, 0x3009, A, "AI", "BOND_LOW"),
          (0x300A, 0x3010, PR, "AI", "6529 AI"),
          (0x3011, 0x3011, A, "AI", "PROVIDER_UNDERBONDED"),
          (0x3012, 0x3012, PR, "AI", "PROVIDER_SUSPENDED"),
          (0x3013, 0x3013, A, "AI", "PROVIDER_EXITING"),
          (0x3014, 0x3014, A, "AI", "WRONG_ASSET"),
          (0x3015, 0x3015, A, "AI", "DEPOSIT_BOUNDS"),
          (0x3016, 0x3016, A, "AI", "BAD_EXPIRY (paid channels, rule version "
           "15)"),
          (0x3017, 0x3017, A, "AI", "VOUCHER_KEYS"),
          (0x3018, 0x3018, PR, "AI", "REFUND_TARGET"),
          (0x3019, 0x3019, A, "AI", "INSUFFICIENT"),
          (0x301A, 0x3020, PR, "AI", "6529 AI"),
          (0x3021, 0x3023, A, "AI", "CHANNEL_STATE, BAD_VOUCHER_SIG, "
           "OVER_DEPOSIT (paid channels, rule version 15)"),
          (0x3024, 0x3024, PR, "AI", "DEPOSIT_SOURCE"),
          (0x3025, 0x3025, A, "AI", "KEY_REMOVED"),
          (0x3026, 0x3026, A, "AI", "PAYER_CAP"),
          (0x3027, 0x3029, A, "AI", "VOUCHER_EARLY, OFFER_NOT_MADE, "
           "PAY_KEY_OF_PROVIDER (paid channels, rule version 15)"),
          (0x302A, 0x3030, PR, "AI", "6529 AI"),
          (0x3031, 0x3032, A, "AI", "WINDOW_OPEN, WINDOW_CLOSED"),
          (0x3033, 0x3034, PR, "AI", "6529 AI (0x3033 held)"),
          (0x3035, 0x3036, A, "AI", "ANCHOR_EXISTS, REQUEST_EXISTS"),
          (0x3037, 0x3040, PR, "AI", "6529 AI"),
          (0x3041, 0x3041, A, "AI", "DEADLINE_PASSED"),
          (0x3042, 0x3042, PR, "AI", "6529 AI"),
          (0x3043, 0x3043, A, "AI", "BAD_PATH_OR_SIG (1.17, rule version "
           "10)"),
          (0x3044, 0x3046, A, "AI", "AUDIT_EXISTS, ROUND_STATE, QUORUM"),
          (0x3047, 0x3047, PR, "AI", "6529 AI"),
          (0x3048, 0x3049, A, "AI", "CHALLENGE_LATE, NOT_PROVABLE"),
          (0x304A, 0x304A, PR, "AI", "APPEAL_CLOSED"),
          (0x304B, 0x304D, A, "AI", "NOT_EQUIVOCATION, FAULT_EXISTS, COMMITMENT_STATE"),
          (0x304E, 0x3050, A, "AI", "AUDITOR_REP, COMMIT_INDEX, TOO_FEW_AUDITORS"),
          (0x3051, 0x3051, A, "AI", "TOO_MANY_PENDING"),
          (0x3052, 0x3052, A, "AI", "WITHDRAW_PENDING"),
          (0x3053, 0x3055, PR, "AI", "6529 AI"),
          (0x3056, 0x3056, A, "AI", "DEPOSIT_STATE"),
          (0x3057, 0x3057, A, "AI", "TICKET_LOSES"),
          (0x3058, 0x3058, A, "AI", "TICKET_USED"),
          (0x3059, 0x3059, PR, "AI", "RAND_MISMATCH"),
          (0x305A, 0x305A, A, "AI", "TICKET_EXPIRED"),
          (0x305B, 0x305B, PR, "AI", "NOT_OWNER"),
          (0x305C, 0x305C, A, "AI", "STATUS (1.17, rule version 10)"),
          (0x305D, 0x30FF, R, "AI", "6529 AI, later"),
          (0x3101, 0x3103, A, "CHAMPIONS", "NOT_DAEMON, FOUNDER_SIGNATURE, SETTINGS"),
          (0x3104, 0x3105, A, "CHAMPIONS", "CHARTER_HASH, PROTECTED_FIELD"),
          (0x3106, 0x3106, PR, "CHAMPIONS", "VETOED"),
          (0x3107, 0x3109, A, "CHAMPIONS", "CONSTITUTION_BAR, CHAMPION_TERM_FROZEN, DORMANT"),
          (0x310A, 0x310A, A, "CHAMPIONS", "RECUSAL"),
          (0x310B, 0x3110, PR, "CHAMPIONS", "Champions"),
          (0x3111, 0x3112, A, "CHAMPIONS", "NOT_DRAWN, COMMIT_MISSING"),
          (0x3113, 0x3113, PR, "CHAMPIONS", "NO_AGREEMENT"),
          (0x3114, 0x3116, A, "CHAMPIONS", "SCHEMA, KIND_LIMIT, DAILY_TOTAL"),
          (0x3117, 0x3119, A, "CHAMPIONS", "MEMORY_ROOT, CYCLE, POOL_TOO_SMALL"),
          (0x311A, 0x311B, PR, "CHAMPIONS", "Champions"),
          (0x311C, 0x311D, A, "CHAMPIONS", "ATTESTATION, MANDATE"),
          (0x311E, 0x311E, PR, "CHAMPIONS", "FREEZE_BAR"),
          (0x311F, 0x3121, A, "CHAMPIONS", "NOT_VOTER, VOTE_CLOSED, LIMITED_KEY"),
          (0x3122, 0x3122, A, "CHAMPIONS", "SELF_PAY"),
          (0x3123, 0x3123, R, "CHAMPIONS", "Champions, later"),
          (0x3124, 0x3126, A, "CHAMPIONS", "KIND_PAUSED, FREEZE_VOIDED, "
           "RECIPIENT"),
          (0x3127, 0x313F, R, "CHAMPIONS", "Champions, later"),
          (0x3140, 0x3140, A, "P61", "CHAMPION_FROZEN (Founder-run "
           "champions, rule version 17)"),
          (0x3141, 0x3142, R, "CHAMPIONS", "Champions, later"),
          (0x3143, 0x3144, A, "P61", "CONSENT, DAILY_OUT (Founder-run "
           "champions, rule version 17)"),
          (0x3145, 0x3149, R, "CHAMPIONS", "Champions, later"),
          (0x314A, 0x314C, A, "P61", "STORE_GAP, STORE_VERSION, "
           "STORE_FLAG (Founder-run champions, rule version 17)"),
          (0x314D, 0x314F, R, "CHAMPIONS", "Champions, later"),
          (0x3150, 0x3155, A, "P61", "CHAMPION_PAUSED, NOT_FOUNDER, "
           "CHAMPION_SIGNER, CHAMPION_WALLET, FOUNDER_MERGE, "
           "CHAMPION_MERGED (Founder-run champions, rule version 17)"),
          (0x3156, 0x315B, A, "P61", "CHAMPION_RELEASED, NOT_RELEASED, "
           "TERM_CLOSED, LIST_SENDER, LIST_SENT, SIGNED_BEFORE_KEYS "
           "(Champion key creation on the chain, rule version 18)"),
          (0x315C, 0x31FF, R, "CHAMPIONS", "Champions, later"),
          (0x3201, 0x32FF, R, "ORGS", "Organizations"),
          (0x3301, 0x3305, A, "P61", "LINE_CLOSED, BRIDGE_CAP, "
           "BELOW_MINIMUM, WRONG_LINE_KIND, NOT_EXPIRED (bridge)"),
          (0x3306, 0x3306, A, "BRIDGE", "LINE_INVALID"),
          (0x3307, 0x3307, A, "P61", "CONTRACT_NOT_LIVE (bridge)"),
          (0x3308, 0x330A, A, "BRIDGE", "MOVE_PENDING, NO_MOVE_WAITING, "
           "HANDOVER_PENDING"),
          (0x330B, 0x33FF, R, "BRIDGE", "Bridge"),
          (0x3401, 0x3402, A, "P61", "ASSET_KIND, SUPPLY_CAP (created "
           "assets, rule version 12)"),
          (0x3403, 0x3403, A, "ASSETS", "ASSET_RECIPIENT_NOT_BOUND"),
          (0x3404, 0x3405, A, "P61", "COLLECTION_LOCKED, "
           "INSUFFICIENT_HOLDING (the 6529 NFT, rule version 12)"),
          (0x3406, 0x3406, R, "ASSETS", "Assets and NFTs"),
          (0x3407, 0x3407, A, "P61", "SELF_FILL (the 6529 NFT market, rule "
           "version 14)"),
          (0x3408, 0x3408, A, "P61", "NFT_SELF_TRANSFER (the 6529 NFT, rule "
           "version 12)"),
          (0x3409, 0x340A, A, "P61", "ORDER_CURRENCY, ORDER_QUANTITY (the "
           "6529 NFT market, rule version 14)"),
          (0x340B, 0x340D, R, "ASSETS", "Assets and NFTs"),
          (0x340E, 0x340E, A, "P61", "TEST_ASSET (created assets, rule "
           "version 12)"),
          (0x340F, 0x340F, R, "ASSETS", "Assets and NFTs"),
          (0x3410, 0x3414, A, "P61", "WORK_NOT_OPEN, WORK_RETIRED, "
           "POWER_NOT_HELD, COVENANT_BANNED, CLASS_CLOSED (the 6529 NFT, rule "
           "version 12)"),
          (0x3415, 0x3415, A, "ASSETS", "MINT_WINDOW"),
          (0x3416, 0x3416, A, "ASSETS", "MINT_BY_SALE"),
          (0x3417, 0x3417, A, "P61", "PRICE_MISMATCH (the 6529 NFT, rule "
           "version 12)"),
          (0x3418, 0x3419, A, "ASSETS", "UNIT_BOUND, GIFT_NOT_ALLOWED"),
          (0x341A, 0x341A, A, "P61", "UNIT_STATE (the 6529 NFT, rule version "
           "12)"),
          (0x341B, 0x341B, A, "P61", "RECEIPT_LIMIT (the 6529 NFT, rule "
           "version 12)"),
          (0x341C, 0x341E, A, "P61", "ORIGINAL_USED, CLASS_RULE, "
           "MINT_NOT_AUTHORIZED (the 6529 NFT, rule version 12)"),
          (0x341F, 0x3420, A, "P61", "ACT_NOT_PENDING, CANCEL_SAME_WALLET "
           "(the 6529 NFT content changes, rule version 18)"),
          (0x3421, 0x3421, A, "P61", "OFFER_NOT_READY"),
          (0x3422, 0x3422, A, "P61", "FLOOR_UNMET (the 6529 NFT, rule version "
           "12)"),
          (0x3423, 0x3423, A, "P61", "RECEIPT_EXPIRED (the 6529 NFT, rule "
           "version 12)"),
          (0x3424, 0x3424, A, "P61", "DRAFT_EXPIRED (the 6529 NFT, rule "
           "version 12)"),
          (0x3425, 0x3425, A, "P61", "SPLIT_UNSIGNED (the 6529 NFT, rule "
           "version 12)"),
          (0x3426, 0x342F, R, "ASSETS", "Assets and NFTs"),
          (0x3430, 0x3430, A, "P61", "ORDER_DEAD"),
          (0x3431, 0x3431, R, "ASSETS", "Assets and NFTs"),
          (0x3432, 0x3433, A, "P61", "ORDER_NOT_STARTED, ORDER_PRIVATE (the "
           "6529 NFT market, rule version 14)"),
          (0x3434, 0x3434, A, "ASSETS", "SALE_UNDER_GIFT"),
          (0x3435, 0x3435, A, "P61", "FILL_LIMIT (the 6529 NFT market, rule "
           "version 14)"),
          (0x3436, 0x3436, A, "P61", "BATCH_EMPTY"),
          (0x3437, 0x3439, A, "ASSETS", "AUCTION_TIME, BID_TOO_LOW, "
           "SALE_HORIZON"),
          (0x343A, 0x343A, A, "P61", "RESALE_NOT_LOWER"),
          (0x343B, 0x343B, R, "ASSETS", "Assets and NFTs"),
          (0x343C, 0x343C, A, "P61", "RESALE_SIGNERS"),
          (0x343D, 0x343D, A, "P61", "SALE_OPEN"),
          (0x343E, 0x343E, A, "ASSETS", "MAKER_KEEP"),
          (0x343F, 0x343F, R, "ASSETS", "ASSET_NOT_SETTLEABLE (held for "
           "CLASS_ADD)"),
          (0x3440, 0x3445, A, "ASSETS", "SWAP_NOT_ALLOWED, SEALED_PHASE, "
           "SEALED_OPENING, SEALED_DEPOSIT, BID_EXISTS, NO_MATCH"),
          (0x3446, 0x3448, A, "ASSETS", "BASIS_FLOOR, FILL_SHAPE, "
           "ANY_UNIT_FROZEN"),
          (0x3449, 0x3449, A, "P61", "FILL_HELD (the 6529 NFT market, rule "
           "version 14)"),
          (0x344A, 0x344F, R, "ASSETS", "Assets and NFTs"),
          (0x3450, 0x3452, A, "P61", "MODE_RULE, OFFER_EARLY, VERSION_RANGE "
           "(the 6529 NFT content changes, rule version 18)"),
          (0x3453, 0x3453, A, "P61", "MACHINE_RULE"),
          (0x3454, 0x3454, A, "P61", "STATE_MISMATCH"),
          (0x3455, 0x3455, A, "P61", "TRIGGER_UNMET"),
          (0x3456, 0x3456, A, "P61", "DRAFT_ORDER"),
          (0x3457, 0x3457, A, "P61", "BLOB_PROOF"),
          (0x3458, 0x3458, A, "P61", "BLOB_RETIRED"),
          (0x3459, 0x3459, A, "P61", "BLOB_INCOMPLETE"),
          (0x345A, 0x345A, A, "P61", "SCRIPT_RULE"),
          (0x345B, 0x345C, A, "ASSETS", "SEED_TERMS, SEED_NOT_READY"),
          (0x345D, 0x345D, A, "P61", "SEED_PENDING"),
          (0x345E, 0x3460, R, "ASSETS", "Assets and NFTs"),
          (0x3461, 0x3461, A, "P61", "ENDOW_DRAWER"),
          (0x3462, 0x3462, A, "P61", "ENDOW_BOUND"),
          (0x3463, 0x3463, A, "P61", "ATTEST_DUPLICATE"),
          (0x3464, 0x3464, A, "P61", "ATTEST_LIST_FULL"),
          (0x3465, 0x3465, A, "P61", "ATTEST_SLOT"),
          (0x3466, 0x3466, A, "P61", "ATTEST_OUTRANKED"),
          (0x3467, 0x3467, A, "P61", "ATTEST_FIXED"),
          (0x3468, 0x3468, A, "P61", "ATTEST_LANE"),
          (0x3469, 0x3469, A, "P61", "CLAIM_NOT_ALLOWED"),
          (0x346A, 0x346A, A, "P61", "ATTEST_DEAD"),
          (0x346B, 0x346F, R, "ASSETS", "Assets and NFTs"),
          (0x3470, 0x3470, A, "P61", "RIGHT_NOT_GRANTABLE"),
          (0x3471, 0x3471, A, "P61", "RIGHT_TAKEN"),
          (0x3472, 0x3472, A, "P61", "NFT_GRANT_LIMIT"),
          (0x3473, 0x3473, A, "P61", "GRANT_FIXED"),
          (0x3474, 0x3474, A, "ASSETS", "HOLD_LIMIT"),
          (0x3475, 0x3475, A, "P61", "HOLD_FIXED"),
          (0x3476, 0x3476, A, "P61", "VOTE_ASSIGNED"),
          (0x3477, 0x3477, A, "ASSETS", "CHILD_GRANTED"),
          (0x3478, 0x3478, A, "P61", "TERM_RANGE"),
          (0x3479, 0x3479, A, "ASSETS", "BIND_GATE"),
          (0x347A, 0x347B, A, "ASSETS", "BIND_CAP, CHILD_MUTABLE"),
          (0x347C, 0x347C, A, "ASSETS", "BIND_MOVE"),
          (0x347D, 0x3480, A, "ASSETS", "VAULT_FULL, VAULT_DEPTH, "
           "VAULT_ENTRY, NOT_VAULTABLE"),
          (0x3481, 0x3481, A, "P61", "VAULT_NOT_EMPTY"),
          (0x3482, 0x3482, A, "ASSETS", "SLOT_RULE"),
          (0x3483, 0x3483, A, "P61", "RECIPE_RULE"),
          (0x3484, 0x3484, A, "P61", "RECIPE_CLOSED"),
          (0x3485, 0x3485, A, "P61", "RECIPE_SAME_WORK"),
          (0x3486, 0x3486, A, "P61", "CITE_LICENSE"),
          (0x3487, 0x3487, A, "P61", "DERIVE_SHARE"),
          (0x3488, 0x3488, A, "ASSETS", "RELEASE_PENDING"),
          (0x3489, 0x348A, R, "ASSETS", "Assets and NFTs"),
          (0x348B, 0x348B, A, "ASSETS", "CHILD_BOUND"),
          (0x348C, 0x348C, R, "ASSETS", "Assets and NFTs"),
          (0x348D, 0x348D, A, "P61", "BOUND_NO_HOLD"),
          (0x348E, 0x348E, A, "P61", "DRAFT_FIXED"),
          (0x348F, 0x348F, A, "ASSETS", "GATE_OPEN"),
          (0x3490, 0x3490, A, "ASSETS", "POT_CLOSED"),
          (0x3491, 0x3491, A, "P61", "POT_ASSET"),
          (0x3492, 0x3494, A, "ASSETS", "POT_SMALL, POT_NO_HOLDERS, "
           "POT_INDEX_FULL"),
          (0x3495, 0x3495, R, "ASSETS", "Assets and NFTs"),
          (0x3496, 0x3496, A, "ASSETS", "POT_EXPORT"),
          (0x3497, 0x3497, A, "P61", "LIEN_STATE"),
          (0x3498, 0x3498, A, "P61", "LIEN_UNIT"),
          (0x3499, 0x3499, A, "P61", "LIEN_TERM"),
          (0x349A, 0x349A, A, "P61", "LIEN_RIGHT"),
          (0x349B, 0x349B, A, "P61", "LIEN_FLOOR"),
          (0x349C, 0x349C, A, "P61", "APPROVAL_PENDING"),
          (0x349D, 0x349D, A, "P61", "APPROVAL_NOT_NEEDED"),
          (0x349E, 0x349E, A, "ASSETS", "POT_LOT"),
          (0x349F, 0x349F, A, "P61", "LIEN_BINDING"),
          (0x34A0, 0x34A0, A, "P61", "LIEN_TEST_WORK"),
          (0x34A1, 0x34A1, A, "P61", "LIEN_PAY"),
          (0x34A2, 0x34AF, R, "ASSETS", "Assets and NFTs"),
          (0x34B0, 0x34B2, A, "ASSETS", "BRIDGE_NOT_OPEN, "
           "EXPORT_FORBIDDEN, NOT_EXPORTABLE"),
          (0x34B3, 0x34B3, R, "ASSETS", "Unused"),
          (0x34B4, 0x34B5, A, "ASSETS", "TRANSIT_OPEN, RETURN_BASIS_FLOOR"),
          (0x34B6, 0x34B6, R, "ASSETS", "Import (held)"),
          (0x34B7, 0x34B7, A, "ASSETS", "ARRIVAL_UNBACKED"),
          (0x34B8, 0x34B8, A, "P61", "SET_APPROVAL"),
          (0x34B9, 0x34B9, A, "P61", "SET_SHAPE"),
          (0x34BA, 0x34BA, A, "P61", "NO_TWIN"),
          (0x34BB, 0x34BB, A, "P61", "SEAL_STATE"),
          (0x34BC, 0x34BC, A, "P61", "CUSTODY_TERM"),
          (0x34BD, 0x34BD, A, "ASSETS", "CLASS_ASSET"),
          (0x34BE, 0x34BE, A, "P61", "SEAL_NOT_DUE"),
          (0x34BF, 0x34BF, A, "P61", "SEAL_MISMATCH"),
          (0x34C0, 0x34FF, R, "ASSETS", "Assets and NFTs"),
          (0x3501, 0x3506, A, "P61", "ASSET_NOT_POOLABLE to SWAP_HELD "
           "(pools)"),
          (0x3507, 0x35FF, R, "AMM", "AMM pools, later"),
          (0x3601, 0x36FF, R, "ZKVOTE", "Anonymous voting"),
          (0x3701, 0x37FF, R, "AGENTS", "Agents"),
          (0x3801, 0x3806, A, "ASSETS", "FEATURE_OFF, PARTY_RULE, "
           "WORK_AUTH_KIND, AUTH_SPENT, AUTH_NO, STATE_BLOCKS"),
          (0x3807, 0x380C, A, "ASSETS", "NOT_LIVE, SEATS_FULL, "
           "BALLOT_STATE, WRITE_RULE, FIELD_STALE, TERM_RULE"),
          (0x380D, 0x3812, A, "ASSETS", "EMISSION_FULL, EARN_RULE, "
           "EARN_TAKEN, RULE_RATCHET, TERM_ENDED, ROLE_RULE"),
          (0x3813, 0x3813, A, "ASSETS", "ASSET_RETIRED"),
          (0x3814, 0x383F, R, "ASSETS", "NF7, later"),
          (0x3840, 0x3845, A, "ASSETS", "NO_REACH, COURT_MAY, UNDER_STOP, "
           "ANCHORED, ISSUE_PAUSED, REFUND_UNFUNDED"),
          (0x3846, 0x384B, A, "ASSETS", "STOP_TERM, FREEZE_GAP, "
           "OUT_OF_REACH, HOLDER_CHANGED, NOT_STOPPED, RECOVER_WAIT"),
          (0x384C, 0x3851, A, "ASSETS", "REVOKE_WINDOW, NOT_NARROWER, "
           "REACH_SHAPE, STOP_LIVE, NARROWING_PENDING, TAKE_OPEN"),
          (0x3852, 0x3856, A, "ASSETS", "REFUND_ORDER, TAKE_TERMS, "
           "CUT_TIME, TAKE_SIZE, ENTRY_COUNT"),
          (0x3857, 0x387F, R, "ASSETS", "NF8, later"),
          (0x3880, 0x3885, A, "ASSETS", "ACCOUNT_EXISTS, ACCOUNT_RULE, "
           "ACCOUNT_ASSET, ACCOUNT_PAUSED, ACCOUNT_SHORT, ORDER_MISSING"),
          (0x3886, 0x388B, A, "ASSETS", "COURT_LIMIT, ORDER_PLACED, "
           "DRAW_STATE, DRAW_LIMIT, REDEEM_EARLY, ESCROW_STATUS"),
          (0x388C, 0x3891, A, "ASSETS", "ESCROW_CONDITION, "
           "ESCROW_REFUNDING, ISSUE_ESCROW_NOT_DUE, ESCROW_COVER, ESCROW_RAISE, "
           "ESCROW_ISSUE"),
          (0x3892, 0x3897, A, "ASSETS", "ORDER_NOT_DUE, HOLDER_LIMIT, "
           "HOLDING_LIMIT, MINT_LIMIT, CONTROL_THRESHOLD, LIEN_RANK"),
          (0x3898, 0x389D, A, "ASSETS", "DATES_FEEDER, CATEGORY_LIMIT, "
           "LIEN_SALE, LIEN_RESERVE, REFUND_KEPT, STAKE_AMOUNT"),
          (0x389E, 0x38DF, R, "ASSETS", "NF9, later"),
          (0x38E0, 0x38FF, R, "ASSETS", "NFT instruments, later"),
          (0x3901, 0x39FF, F, "-", "Module 0x19"),
          (0x3A01, 0x3A02, R, "P61", "RECORD_ABSENT, RECORD_NOT_LIVE "
           "(provisional until a use is decided; Messaging devices and "
           "records)"),
          (0x3A03, 0x3AFF, R, "P61", "Records, later"),
          (0x3B01, 0xEFFF, F, "-", "Modules 0x1B-0xCF"),
          (0xF001, 0xFFFF, A, "P40 P61", "System faults: the node halts"),
      ])

space("scheduleKey", "Schedule keys", 16,
      "A rule-schedule key (3.2): group << 8 | index. A new kind of value "
      "is a new key (3.1).", [
          (0x0101, 0x0104, A, "P61", "Slot clock"),
          (0x0105, 0x0105, A, "P61", "backupDelayMs (8.2, rule version "
           "4)"),
          (0x0201, 0x0205, A, "P61", "Sizes"),
          (0x0211, 0x021C, A, "P61", "sectionCap.1 to .12: 0x0210 + the "
           "section id"),
          (0x021D, 0x021D, A, "P61", "sectionCap.13"),
          (0x0301, 0x030C, A, "P61", "Peers and the mempool; the transaction topic's txTopicMaxItems and txTopicMaxBytes (3.5)"),
          (0x0401, 0x0405, A, "P61", "Committees"),
          (0x0406, 0x040B, A, "P61", "maxRosterKeys, rosterFixMs, "
           "faultWindowDays, incidentLadder, faultExclusionFrom, "
           "safetyExclusion (8.1, 8.5)"),
          (0x040C, 0x040C, A, "P61", "proposerWindowEpochs (8.2, rule "
           "version 3)"),
          (0x040D, 0x041F, R, "P61", "Consensus objects, later (section "
           "8)"),
          (0x0501, 0x050B, A, "P61", "Fork choice and finality"),
          (0x0601, 0x061A, A, "P61", "Transactions and accounts"),
          (0x061B, 0x061D, A, "P61", "importFileHash, rejoinWaitMs, "
           "importRecordsPerBlock (1.14, rule version 6)"),
          (0x061E, 0x061E, A, "P61", "memberChangeDelayMs (the identity "
           "control rule, rule version 11)"),
          (0x061F, 0x062F, R, "GROUPS", "Identity groups"),
          (0x0630, 0x0638, R, "GROUPS", "Delegations and Ethereum "
           "approvals; 0x0638 maxApprovalsPerAddress with the approvals line"),
          (0x0639, 0x063B, A, "P61", "ethApprovalLifetimeMs, "
           "approvalsContract, approvalFactsUntil (6529 Approvals v2 on "
           "Ethereum, rule version 18)"),
          (0x063C, 0x063F, R, "GROUPS", "Delegations and Ethereum "
           "approvals"),
          (0x0640, 0x0640, A, "P61", "maxRepReads"),
          (0x0641, 0x0642, N, "-", "Held, never assigned: the "
           "catalogue's networkFastNum and networkFastDen, retired, since "
           "the network account's fast share is finality's"),
          (0x0643, 0x0646, A, "P61", "networkSlowNum, networkSlowDen, "
           "networkDelayMs, networkProposeBps (the network account)"),
          (0x0647, 0x0648, R, "P61", "networkNoticeSec, "
           "networkLowerWindowSec: the network account's Ethereum pairs, "
           "later"),
          (0x0649, 0x0649, A, "P61", "proposalFormsFromRuleVersion "
           "(shared account rule changes by proposal, rule version 15)"),
          (0x064A, 0x064F, R, "P61", "Proposal mode, later"),
          (0x0650, 0x0650, A, "P61", "policyFeePerDay"),
          (0x0651, 0x0653, A, "P61", "maxSponsorMs, sponsorFailStrikes, "
           "maxEscrowMs (fee sponsors and escrow, rule version 11)"),
          (0x0654, 0x0654, A, "P61", "maxAllowanceMs"),
          (0x0655, 0x0656, A, "P61", "escrowSettleMarginMs, "
           "escrowEndRetries (escrow, rule version 11)"),
          (0x0657, 0x065B, R, "P61", "Accounts, later (0x065A section "
           "C's)"),
          (0x065C, 0x065C, A, "P61", "heldFromRuleVersion (held transfers, "
           "rule version 11)"),
          (0x065D, 0x065F, A, "P61", "handleMinTdh, handleClaimWaitMs, "
           "handleSeasonDays (rule version 8's handle claims)"),
          (0x0660, 0x0668, A, "P61", "wavesImportFileHash, "
           "maxDecisionsPerWave, maxEntriesPerAuthor, minGapMs, maxGapMs, "
           "maxTimeLockMs, maxLivePauses, maxActiveEntries, maxVotesPerVoter "
           "(1.15, 1.16, rule version 7)"),
          (0x0669, 0x067F, R, "P61", "Waves and decisions, later"),
          (0x0680, 0x0686, A, "P61", "maxGranteesPerTx, "
           "maxGrantsPerGrantor, maxScopeItems, maxNarrowScopes, "
           "maxRevokesPerTx, minGrantAmount, grantScanWaitMs (proxy TDH, "
           "rule version 10)"),
          (0x0687, 0x068F, R, "P61", "Proxy TDH, later"),
          (0x0690, 0x0690, A, "P61", "everydayReserve (accounts, rule "
           "version 9)"),
          (0x0691, 0x0693, A, "P61", "holdWindowFactor, holdDelayMs, "
           "holdLifeMs (delayed large payments, rule version 17)"),
          (0x0694, 0x0694, A, "P61", "walletCosignFromRuleVersion "
           "(co-signing through a wallet's own rules, rule version 17)"),
          (0x0695, 0x0695, A, "P61", "handleFixFileHash (handle "
           "corrections, rule version 13)"),
          (0x0696, 0x0696, A, "P61", "handleMinLevel (rule version 21)"),
          (0x0697, 0x069F, R, "P61", "Accounts and wallets, later"),
          (0x0701, 0x0702, A, "P61", "byteRu, stateRuPerByte"),
          (0x0711, 0x0712, A, "P61", "feeResource.1, feeResource.2 (0x0710 "
           "+ the resource id)"),
          (0x0713, 0x0714, R, "AI", "feeResource.3, feeResource.4"),
          (0x0715, 0x0716, PR, "STREAMS", "feeResource.5, feeResource.6"),
          (0x0801, 0x0802, A, "P61", "System work"),
          (0x0803, 0x0803, A, "P61", "deadlineWorkBps"),
          (0x0804, 0x0804, A, "P61", "reclaimItemsMax"),
          (0x0901, 0x0906, A, "P61", "Issuance and vesting"),
          (0x0907, 0x0908, A, "P61", "payoutCreditFee, "
           "maxSettleCredits (7.5)"),
          (0x0909, 0x0909, A, "P61", "currencyAsset (3.6)"),
          (0x090A, 0x090A, A, "P61", "offRosterSettleDays (7.5)"),
          (0x090B, 0x090B, A, "P61", "offRosterWorkBps (7.5)"),
          (0x090C, 0x090C, A, "P61", "vestRule (7.4, rule version 3)"),
          (0x090D, 0x090D, A, "P61", "awardWalkDaysMax (7.5, rule version 6)"),
          (0x090E, 0x091F, R, "P61", "Awards, later"),
          (0x0A01, 0x0A03, A, "P61", "Retention and the TDH apply"),
          (0x0A04, 0x0A09, A, "P61", "tdhAgreeMode, tdhPendingDays, "
           "tdhAttestItemsMax, tdhAttestKeysMax, tdhFloorNum, tdhFloorDen "
           "(8.10, rule version 5)"),
          (0x0B01, 0x0B5F, R, "AI", "6529 AI"),
          (0x0B60, 0x0B61, A, "AI", "CH_MIN_DEPOSIT, CH_MAX_DEPOSIT (paid "
           "channels, rule version 15)"),
          (0x0B62, 0x0B62, R, "AI", "6529 AI"),
          (0x0B63, 0x0B65, A, "AI", "CH_MIN_LIFETIME, CH_MAX_LIFETIME, "
           "CH_GRACE (paid channels, rule version 15)"),
          (0x0B66, 0x0B6C, R, "AI", "6529 AI"),
          (0x0B6D, 0x0B6D, A, "AI", "auditRefMax"),
          (0x0B6E, 0x0B6E, R, "AI", "6529 AI"),
          (0x0B6F, 0x0B6F, A, "P61", "GAP_MIN_MS"),
          (0x0B70, 0x0BFF, R, "AI", "6529 AI"),
          (0x0C01, 0x0CFF, R, "CHAMPIONS", "Champions"),
          (0x0D01, 0x0D01, A, "STREAMS", "standingMaxSeats"),
          (0x0D02, 0x0D02, A, "STREAMS", "standingMinDays"),
          (0x0D03, 0x0D03, A, "STREAMS", "standingNoticeDays"),
          (0x0D04, 0x0D04, A, "STREAMS", "standingNoticeMaxDays"),
          (0x0D05, 0x0D05, A, "STREAMS", "standingNoticeBytesPerDay"),
          (0x0D06, 0x0D06, A, "STREAMS", "standingClaimWindowDays"),
          (0x0D07, 0x0D08, PR, "STREAMS", "Streams and storage"),
          (0x0D09, 0x0D09, A, "STREAMS", "standingMaxNodes"),
          (0x0D0A, 0x0D0A, A, "STREAMS", "standingWindowDays"),
          (0x0D0B, 0x0D0B, A, "STREAMS", "standingSwapDays"),
          (0x0D0C, 0x0D0C, A, "STREAMS", "maxParticipants"),
          (0x0D0D, 0x0D0D, A, "STREAMS", "storeAuditDays"),
          (0x0D0E, 0x0D0E, A, "STREAMS", "storeJoinOpenings"),
          (0x0D0F, 0x0D0F, A, "STREAMS", "storeAuditOpenings"),
          (0x0D10, 0x0D10, PR, "STREAMS", "storeProofWindowDays"),
          (0x0D11, 0x0D11, A, "STREAMS", "storeSeedKeepDays"),
          (0x0D12, 0x0D12, A, "STREAMS", "storeMinBytes"),
          (0x0D13, 0x0D13, A, "STREAMS", "storeMaxBytes"),
          (0x0D14, 0x0D14, A, "STREAMS", "storeMoveMinDays"),
          (0x0D15, 0x0D15, PR, "STREAMS", "maxFollowLeaves"),
          (0x0D16, 0x0D16, A, "STREAMS", "maxAttesters"),
          (0x0D17, 0x0D17, A, "P61", "storeRevealShareBps"),
          (0x0D18, 0x0D18, A, "P61", "standingSeedLeadMs"),
          (0x0D19, 0x0DFF, R, "STREAMS", "Streams and storage, later"),
          (0x0E01, 0x0EFF, R, "ORGS", "Organizations"),
          (0x0F01, 0x0F1F, R, "BRIDGE P49", "Bridge and export"),
          (0x0F20, 0x0F22, A, "P61", "bridgeWindowSec, maxBridgeLines, "
           "maxLineContracts (bridge)"),
          (0x0F23, 0x0F25, R, "BRIDGE P49", "Bridge and export: the "
           "catalogue's 0x0F23 and 0x0F24 not used, 0x0F25 bridgeNoticeMs"),
          (0x0F26, 0x0F26, A, "P61", "bridgeMinDivisor (bridge)"),
          (0x0F27, 0x0F3F, R, "BRIDGE P49", "Bridge and export"),
          (0x0F40, 0x0F42, A, "P61", "outboxWindowMinSec, "
           "outboxWindowMaxSec, outboxNoticeMaxSec (export and delivery jobs)"),
          (0x0F43, 0x0F44, R, "BRIDGE P49", "ethCallGasMax, releaseLine"),
          (0x0F45, 0x0F45, A, "P61", "outboxValueRegister (outbox)"),
          (0x0F46, 0x0F46, A, "P61", "outboxOpenRegister (export and delivery jobs)"),
          (0x0F47, 0x0F47, R, "BRIDGE P49", "releaseRegister"),
          (0x0F48, 0x0F48, A, "P61", "outboxEndTries (outbox)"),
          (0x0F49, 0x0F4A, A, "P61", "exportClaimWindowMs, deliveryOpen "
           "(export and delivery jobs)"),
          (0x0F4B, 0x0F4B, A, "P61", "exportNoticeMinSec (export and "
           "delivery jobs)"),
          (0x0F4C, 0x0F60, R, "BRIDGE P49", "Bridge and export"),
          (0x0F61, 0x0F68, A, "P61", "bridgeLine.1 to bridgeLine.8 "
           "(bridge)"),
          (0x0F69, 0x0F70, R, "BRIDGE P49", "Bridge and export"),
          (0x0F71, 0x0F78, A, "P61", "bridgeLineContracts.1 to .8 "
           "(bridge)"),
          (0x0F79, 0x0FFF, R, "BRIDGE P49", "Bridge and export"),
          (0x1001, 0x1002, A, "P61", "maxMintRecipients, maxRoyaltyBps (the "
           "6529 NFT, rule version 12)"),
          (0x1003, 0x1004, A, "P61", "maxOpenOrdersPerMaker, maxOrderMs "
           "(the 6529 NFT market, rule version 14)"),
          (0x1005, 0x1005, A, "P61", "assetCreateFee (created assets, "
           "rule version 12)"),
          (0x1006, 0x1006, A, "P61", "collectionCreateFee (the 6529 NFT, "
           "rule version 12)"),
          (0x1007, 0x1007, A, "P61", "poolCreateFee (pools)"),
          (0x1008, 0x1008, R, "ASSETS AMM", "Held: the retired poolFeeBps"),
          (0x1009, 0x1009, A, "P61", "minLiquidity (pools)"),
          (0x100A, 0x100F, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1010, 0x1013, A, "P61", "maxWorkCreators, maxWorkClasses, "
           "maxSplitRecipients, maxMintUnits (the 6529 NFT, rule version 12)"),
          (0x1014, 0x1016, A, "P61", "maxReceiptsPerRecipient, "
           "maxReceiptsPerSender, receiptExpiryMs (the 6529 NFT, rule version "
           "12)"),
          (0x1017, 0x1019, A, "P61", "draftLifeMs, workCreateFee, "
           "maxWindowMs (the 6529 NFT, rule version 12)"),
          (0x101A, 0x1026, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1027, 0x1027, A, "P61", "maxBatchFills"),
          (0x1028, 0x102F, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1030, 0x1030, A, "P61", "maxMachineStates"),
          (0x1031, 0x1031, A, "P61", "maxMachineTransitions"),
          (0x1032, 0x1032, A, "P61", "maxScriptBytes"),
          (0x1033, 0x1033, A, "P61", "maxLibraryBytes"),
          (0x1034, 0x1034, A, "P61", "maxScriptDeps"),
          (0x1035, 0x1035, A, "P61", "maxAttestBodyBytes"),
          (0x1036, 0x1036, A, "P61", "maxAttestSlots"),
          (0x1037, 0x1038, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1039, 0x1039, A, "P61", "maxMirrors"),
          (0x103A, 0x103A, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x103B, 0x103B, A, "P61", "endowDrawBps"),
          (0x103C, 0x103C, A, "P61", "endowDrawGapMs"),
          (0x103D, 0x103D, A, "P61", "endowHolderAgeMs"),
          (0x103E, 0x103F, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1040, 0x1040, A, "P61", "maxGrantsPerUnit"),
          (0x1041, 0x1041, A, "P61", "maxGrantMs"),
          (0x1042, 0x1042, A, "P61", "maxLockMs"),
          (0x1043, 0x1047, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1048, 0x1048, A, "P61", "maxSlotsPerWork"),
          (0x1049, 0x1049, A, "P61", "maxRecipesPerWork"),
          (0x104A, 0x104A, A, "P61", "maxRecipeInputs"),
          (0x104B, 0x104B, A, "P61", "maxRecipeOutputs"),
          (0x104C, 0x104C, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x104D, 0x104D, A, "P61", "maxCitations"),
          (0x104E, 0x1051, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1052, 0x1052, A, "P61", "maxLienMs"),
          (0x1053, 0x1053, A, "P61", "lienOfferMs"),
          (0x1054, 0x1054, A, "P61", "minRefiMs"),
          (0x1055, 0x1055, A, "P61", "maxRefiMs"),
          (0x1056, 0x1056, A, "P61", "approvalLifeMs"),
          (0x1057, 0x105F, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1060, 0x1062, A, "ASSETS", "nftBridge.1 to nftBridge.3"),
          (0x1063, 0x1065, A, "ASSETS", "maxNftBridges, nftWindowSec, "
           "nftReturnWaitMs"),
          (0x1066, 0x1067, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1068, 0x1068, A, "P61", "maxSetMembers"),
          (0x1069, 0x1069, A, "P61", "custodyMaxMs"),
          (0x106A, 0x106F, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1070, 0x1072, PR, "ASSETS", "maxWorkParties, maxWorkFields, "
           "maxDeriveRows"),
          (0x1073, 0x107F, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1080, 0x1082, PR, "ASSETS", "maxScopes, maxReachTargets, "
           "maxStrip"),
          (0x1083, 0x10FF, R, "ASSETS AMM", "Assets, NFTs and pools"),
          (0x1101, 0x11FF, R, "AGENTS ZKVOTE", "Agents and anonymous "
           "voting"),
          (0x1201, 0x1203, A, "P61", "ethStart, ethMinAgeMs, "
           "ethKnownUntil (Ethereum input, rule version 13)"),
          (0x1204, 0x1205, R, "P61", "ethItemMaxRu, ethEventMaxRu; the "
           "catalogue's, for listed contracts"),
          (0x1206, 0x1209, A, "P61", "ethHeaderKeepMs, ethProofKeepMs, "
           "maxEthStepBytes, ethInputFrozen (rule version 13)"),
          (0x120A, 0x120B, A, "P61", "maxEthLines, ethLineProofMs "
           "(listed contracts)"),
          (0x120C, 0x120D, R, "P61", "ethSlotSec, ethSlotNext; the "
           "catalogue's, not used under attestation"),
          (0x120E, 0x1211, A, "P61", "ethChainId, ethGridBlocks, "
           "ethAttestWindow, ethAttestItemsMax (rule version 13)"),
          (0x1212, 0x1220, R, "P61", "Ethereum input, later"),
          (0x1221, 0x1240, A, "P61", "ethLine.1 to ethLine.32 (listed "
           "contracts)"),
          (0x1241, 0x12FF, R, "P61", "Ethereum input, later"),
          (0x1301, 0xEFFF, F, "-", "Later features"),
          (0xF000, 0xFFFF, N, "-", "Never assigned; vectors use 0xFF01 "
           "as an unregistered key"),
      ])

space("bodySection", "Body sections", 8, "The number space is 8 bits wide. CE encodes "
      "sectionId in 16 bits (2.4).", [
          (0, 0, N, "-", "Never a section"),
          (1, 7, A, "P61", "CONTEXT, SYSTEM, VOTES, AUTH, FAULTS, TXS, "
           "BLOCK_SIGNATURE"),
          (8, 8, R, "AI", "INFERENCE"),
          (9, 12, R, "P61", "ACCESS_LISTS, PIECES, PROOF_REF, "
           "INCLUSION_LISTS"),
          (13, 13, A, "P61", "STORE_ATTACHMENT"),
          (14, 239, F, "-", "Later features"),
          (240, 255, N, "-", "Never assigned"),
      ])

space("feeResource", "Fee resources", 8, "Section 6's resource ids.", [
    (0, 0, N, "-", "Never a resource"),
    (1, 2, A, "P61", "Bytes and RU of TXS"),
    (3, 4, R, "AI", "INFERENCE's resources"),
    (5, 6, F, "-", "Later fee resources"),
    (7, 239, F, "-", "Later features"),
    (240, 255, N, "-", "Never assigned"),
])

space("addressVia", "Binding kinds", 8,
      "AddressBinding's `via` field.", [
    (0, 0, N, "-", "Never a binding kind"),
    (1, 4, A, "P31", "ANCHOR, CLUSTER, CONTRACT_AUTH, LEGACY_ANCHOR"),
    (5, 5, A, "P61", "MERGED (5.7)"),
    (6, 6, PR, "AI", "VAULT (moved here from 5)"),
    (7, 8, A, "P61", "IMPORTED, JOINED (1.14)"),
    (9, 9, A, "P61", "MAJORITY (the identity control rule, rule "
     "version 11)"),
    (10, 15, R, "GROUPS", "Identity groups' joins"),
    (16, 255, F, "-", "Later features"),
])

space("legacyKind", "LegacyId kinds", 8,
      "LegacyId's uint8 kind (1.6): the kind of 6529.io object a uuid "
      "names.", [
    (0, 0, N, "-", "Never a kind"),
    (1, 1, A, "P31", "PROFILE"),
    (2, 6, A, "P61", "GROUP, WAVE, DECISION, ENTRY, POLL (1.15, rule "
     "version 7)"),
    (7, 15, R, "P61", "Later imports"),
    (16, 239, F, "-", "Later features"),
    (240, 255, N, "-", "Never assigned"),
])

# Names one number had before an owner's rename; not collisions.
RENAMES = [
    ("error", 0x2B10, "STREAM_FIELD", "STANDING_FIELD"),
    ("error", 0x2B13, "STREAM_LIMIT", "STANDING_LIMIT"),
    ("error", 0x2B14, "STREAM_STATE", "STANDING_STATE"),
    ("error", 0x2B16, "ALREADY_SEATED", "ALREADY_IN"),
    ("error", 0x2B22, "NOT_APPLICANT", "NOT_PARTICIPANT"),
    ("family", 0x0B10, "Stream", "StandingPay"),
    ("family", 0x0B14, "Holding", "StoreHolding"),
    ("family", 0x0B15, "StreamSeeds", "DaySeeds"),
    ("family", 0x0B16, "StreamCount", "SeedCursor"),
    ("family", 0x0B18, "Applicant", "Participant"),
    ("family", 0x0B19, "ApplicantOf", "ParticipantOf"),
    ("numberKind", 0x000E, "STREAM", "STANDING"),
    ("objectKind", 0x0B10, "streamId", "STANDING"),
    ("objectKind", 0x0B13, "controlled", "STORE"),
    ("opType", 0x0B10, "STREAM_OPEN", "STANDING_OPEN"),
    ("opType", 0x0B11, "STREAM_TOPUP", "STANDING_TOPUP"),
    ("opType", 0x0B12, "STREAM_STOP", "STANDING_STOP"),
    ("opType", 0x0B13, "STREAM_JOIN", "STANDING_JOIN"),
    ("opType", 0x0B14, "STREAM_PROVE", "STORE_PROVE"),
    ("opType", 0x0B15, "STREAM_CLAIM", "STANDING_CLAIM"),
    ("opType", 0x0B16, "STREAM_LEAVE", "STANDING_LEAVE"),
    ("opType", 0x0F48, "STREAM_CLOSE", "STANDING_CLOSE"),
    ("opType", 0x0F49, "STREAM_PURGE", "STANDING_PURGE"),
    ("scheduleKey", 0x0D01, "streamMaxSeats", "standingMaxSeats"),
    ("scheduleKey", 0x0D02, "streamMinDays", "standingMinDays"),
    ("scheduleKey", 0x0D03, "streamNoticeDays", "standingNoticeDays"),
    ("scheduleKey", 0x0D04, "streamNoticeMaxDays", "standingNoticeMaxDays"),
    ("scheduleKey", 0x0D05, "streamNoticeBytesPerDay", "standingNoticeBytesPerDay"),
    ("scheduleKey", 0x0D06, "streamClaimWindowDays", "standingClaimWindowDays"),
    ("scheduleKey", 0x0D09, "streamMaxNodes", "standingMaxNodes"),
    ("scheduleKey", 0x0D0A, "streamWindowDays", "standingWindowDays"),
    ("scheduleKey", 0x0D0B, "streamSwapDays", "standingSwapDays"),
    ("scheduleKey", 0x0D0C, "maxApplicantsPerSeat", "maxParticipants"),
    ("scheduleKey", 0x0D0E, "storeCommitOpenings", "storeJoinOpenings"),
    ("principalKind", 2, "COMMUNITY", "SHARED"),
    ("family", 0x0D03, "TdhExport", "TdhDay"),
    ("family", 0x0F01, "OutboxAction", "OutboxEntry"),
    ("opType", 0x0610, "COMPETITION_CREATE", "DECISION_CREATE"),
    ("opType", 0x0611, "COMPETITION_ARCHIVE", "DECISION_ARCHIVE"),
    ("opType", 0x0F19, "DECISION_OPEN_SCHEDULED", "RESULT_OPEN_SCHEDULED"),
    ("opType", 0x0F1A, "DECISION_SETTLE", "RESULT_SETTLE"),
    ("family", 0x0601, "Competition", "Decision"),
    ("family", 0x060A, "Decision", "Result"),
    ("family", 0x060D, "CompetitionPolicy", "DecisionPolicy"),
]

# Numbers that moved when the registry was written (9.10).
MOVES = [
    ("opType", "CHAMPION_MODEL_APPLY", 0x0F3F, 0x0F24, "6529 AI 13.20"),
    ("addressVia", "VAULT", 5, 6, "6529 AI 13.20"),
    ("keyType", "PANEL", 7, 16, "6529 AI 13.20"),
    ("familyGroup", "P43's families", 0x12, 0x15, "P49 4.4"),
    ("signatureRole", "PQ_COSIGNER", 2, 3, "P28 7.11"),
]

# Which owners a document may claim for. P61 holds the registry.
DOC_OWNERS = {
    "P28": {"P28"}, "P31": {"P31"}, "P39": {"P39"}, "P40": {"P40"},
    "P41": {"P41"}, "P49": {"P49"}, "P53": {"P53"}, "P58": {"P58"},
    "AI": {"AI", "CHAMPIONS"}, "STREAMS": {"STREAMS"},
    "GROUPS": {"GROUPS"},
}
SKIP_DOCS = {"README", "SPEC-TEXT-5.7-split-rule-v4.md", "SCALING.md"}
SPACE_ALIASES = {"systemKind": "systemItem", "schemaId": "familyGroup"}


def rows_of(key):
    for k, _, _, _, rows in SPACES:
        if k == key:
            return rows
    return None


def self_check():
    """Rows ascending and disjoint in every space; owners known."""
    n = 0
    for key, _, width, _, rows in SPACES:
        top = (1 << width) - 1
        prev = -1
        for lo, hi, st, own, _ in rows:
            assert lo <= hi <= top, (key, hex(lo))
            assert lo > prev, (key, "overlap or order at", hex(lo))
            assert st in (A, PR, R, F, N), (key, st)
            for o in own.split():
                assert o in OWNERS, (key, o)
            prev = hi
            n += 1
    # P40 3.5: an object's kind is the family ID of the record that
    # holds it, or 0xmm80-0xmmFF of module mm for an object with no
    # family. So an assigned kind is an assigned family's ID or lies
    # in that range.
    for lo, hi, st, _, _ in rows_of("objectKind"):
        for x in range(lo, hi + 1) if st == A else ():
            f = find("family", x)
            assert (x & 0xFF) >= 0x80 or (f is not None and f[2] == A), \
                ("objectKind", hex(x), "follows no assigned family")
    return n


def find(key, x):
    for row in rows_of(key) or []:
        if row[0] <= x <= row[1]:
            return row
    return None


def reference_numbers():
    """(space, number, where) for every number the reference uses."""
    import state as ST
    import schedule as SC
    import envelope as E
    import blocks as B
    import accounts as AC
    import proposals as PRO
    import identity_split as IS
    import operations as OPS
    out = [("family", fid, "state.FAMILIES " + n)
           for fid, n, _, _ in ST.FAMILIES]
    out += [("scheduleKey", k, "schedule " + n)
            for k, n, _, _ in SC.KEYS_ALL + SC.KEYS_V3 + SC.KEYS_V4 +
            SC.KEYS_V5 + SC.KEYS_V6]
    out += [("opType", c, "envelope.NEW_OPS") for c in E.NEW_OPS]
    out += [("opType", c, "envelope.ENVELOPE_OPS") for c in E.ENVELOPE_OPS]
    out += [("opType", c, "envelope.DEFINED_WITHOUT_SCHEMA")
            for c in E.DEFINED_WITHOUT_SCHEMA]
    out += [("holderKind", k, "envelope.HOLDER_KINDS " + n)
            for k, n in E.HOLDER_KINDS.items()]
    out += [("bodySection", k, "blocks.SECTION_NAMES " + n)
            for k, n in B.SECTION_NAMES.items()]
    out += [("queueId", q, "state.QUEUES") for q in ST.QUEUES]
    out += [("opType", c, "queue item") for c in (
        AC.QITEM_PENDING_EXPIRE, PRO.QITEM_PROPOSAL_END,
        PRO.QITEM_PROPOSAL_PURGE, IS.QITEM_KEEP_DUE,
        IS.QITEM_HANDLE_COOLDOWN_END, IS.QITEM_NAMESPACE_CLEANUP,
        OPS.QITEM_GRANT_END)]
    import identities as IDS
    out += [("error", c, "identities.CODES " + n)
            for c, n in IDS.CODES.items()]
    out += [("signatureRole", E.ROLE_JOINER, "envelope.ROLE_JOINER")]
    out += [("addressVia", x, "identities.VIA") for x in
            (IDS.VIA_IMPORTED, IDS.VIA_JOINED)]
    return out


def reference_check():
    """Every number the reference uses lies in an assigned or reserved
    row. Returns the count checked."""
    bad = []
    nums = reference_numbers()
    for key, x, where in nums:
        row = find(key, x)
        if row is None or row[2] in (F, N):
            bad.append("%s 0x%04X (%s): %s" % (
                key, x, where, "free" if row else "not in the registry"))
    assert not bad, bad
    return len(nums)


HEX_SPACES = {"module", "opType", "systemItem", "familyGroup", "family",
              "objectKind", "error", "scheduleKey"}


def fmt(key, width, lo, hi):
    if key in HEX_SPACES:
        f = "0x%02X" if width == 8 else "0x%04X"
    else:
        f = "%d"
    return f % lo if lo == hi else (f % lo) + "-" + (f % hi)


def markdown():
    out = []
    for i, (key, title, width, rule, rows) in enumerate(SPACES):
        out.append("**%s** (`%s`, uint%d). %s" % (title, key, width, rule))
        out.append("")
        out.append("| Numbers | Status | Owner | What |")
        out.append("| --- | --- | --- | --- |")
        for lo, hi, st, own, text in rows:
            who = ", ".join(OWNERS[o] for o in own.split())
            out.append("| %s | %s | %s | %s |" % (
                fmt(key, width, lo, hi), st, who, text))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


BEGIN = "<!-- registry tables: python registry.py markdown -->"
END = "<!-- end of registry tables -->"


def doc_check(path):
    """The specification holds markdown() between BEGIN and END."""
    s = open(path, encoding="utf-8").read()
    a, b = s.index(BEGIN) + len(BEGIN), s.index(END)
    assert s[a:b].strip("\n") == markdown().strip("\n"), \
        "section 9's tables differ from registry.py: regenerate them"


# ---------------------------------------------------------------- claims

def _num(s):
    s = s.strip()
    m = re.fullmatch(r"(0x[0-9A-Fa-f]+|\d+)(?:-(0x[0-9A-Fa-f]+|\d+))?", s)
    if not m:
        return None
    lo = int(m.group(1), 0)
    hi = int(m.group(2), 0) if m.group(2) else lo
    return lo, hi


def _token(name):
    """A claim's name: its first word, after a QUEUE: style prefix; empty
    for a note that holds numbers for someone else."""
    name = re.sub(r"^[A-Z]+:", "", name.strip())
    if re.match(r"(group )?left |\(reserved|reserved|later|RANGE\b|RULE\b",
                name):
        return ""
    m = re.match(r"[A-Za-z][A-Za-z0-9_]*", name)
    return m.group(0) if m else ""


def _part_token(part):
    m = re.search(r"\b[A-Z][A-Z0-9_]{2,}\b", part)
    if m:
        return m.group(0)
    m = re.search(r"[A-Za-z][A-Za-z0-9_]*", part)
    return m.group(0) if m else ""


def names_of(row):
    """{number: name} when the row's text lists one name per number."""
    lo, hi, _, _, text = row
    t = re.sub(r"\([^)]*\)", "", text).split(";")[0]
    parts = [x for x in t.split(",")]
    if len(parts) != hi - lo + 1:
        return {}
    return {lo + i: _part_token(x) for i, x in enumerate(parts)}


def lookup(key, x):
    """The row for x; a family with no row of its own falls back to its
    group's row, and index 0x80-0xFF of a group is never a family."""
    row = find(key, x)
    if row is None and key == "family":
        if x & 0xFF >= 0x80:
            return (x, x, N, "-", "object kinds")
        g = find("familyGroup", x >> 8)
        return g and (x, x) + g[2:]
    return row


def load_claims(paths):
    out = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for ln, line in enumerate(f, 1):
                c = line.rstrip("\n").split("\t")
                if len(c) < 6 or c[0] == "space":
                    continue
                out.append(dict(zip(("space", "number", "name", "doc",
                                     "section", "status"), c[:6]),
                                where="%s:%d" % (p, ln)))
    return out


def check_claims(claims):
    """Returns a list of findings (empty when clean)."""
    found, seen = [], {}
    renamed = {(s, x, a): b for s, x, a, b in RENAMES}
    for c in claims:
        if c["doc"] in SKIP_DOCS or c["status"] == "range-rule":
            continue
        key = SPACE_ALIASES.get(c["space"], c["space"])
        if c["name"].startswith("CONSENSUS:"):
            key = "consensusKey"
        if rows_of(key) is None:
            continue
        r = _num(c["number"])
        if r is None:
            continue
        lo, hi = r
        if key == "familyGroup" and c["space"] == "schemaId":
            lo, hi = lo >> 8, hi >> 8
        tok = _token(c["name"])
        cited = False
        if lo == hi and tok:
            k = (c["space"] if c["space"] == "schemaId" else key, r[0])
            t = renamed.get((key, lo, tok), tok)
            if k in seen and seen[k][0].lower() != t.lower():
                found.append("%s %s: %s (%s %s) and %s (%s %s)" % (
                    k[0], c["number"], seen[k][0], seen[k][1], seen[k][2],
                    t, c["doc"], c["section"]))
            seen.setdefault(k, (t, c["doc"], c["section"]))
            row = lookup(key, lo)
            reg = names_of(row).get(lo, "") if row and k[0] == key                 and key != "objectKind" else ""
            if reg and reg.lower() == t.lower():
                cited = True
            elif reg:
                found.append("%s %s: the registry names it %s, %s %s "
                             "names it %s" % (key, c["number"], reg,
                                              c["doc"], c["section"], t))
        if c["doc"] == "P61" or cited:
            continue
        if not tok:
            continue
        mine = DOC_OWNERS.get(c["doc"], {c["doc"]})
        for x in sorted({lo, hi}):
            row = lookup(key, x)
            if row is None or row[2] in (F, N):
                found.append("%s %s (%s %s %s): %s; take a block first" % (
                    key, c["number"], c["name"][:40], c["doc"], c["section"],
                    "never assigned" if row and row[2] == N else "free"))
            elif not (set(row[3].split()) & mine):
                found.append("%s %s (%s %s %s): in %s's block" % (
                    key, c["number"], c["name"][:40], c["doc"], c["section"],
                    ", ".join(OWNERS[o] for o in row[3].split())))
    return sorted(set(found))


SPECS_CLAIMS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "claims", "specs.tsv")

# Spaces no claims file lists, by name; 9.3's table is each one's list.
UNCLAIMED_SPACES = {
    "signatureRole": "a signature entry's role (1.1, 1.9)",
    "queueId": "4.4's queue ids",
    "bodySection": "a block body's section ids (2.4)",
    "addressVia": "AddressBinding's via field (5.7)",
    "legacyKind": "LegacyId's kind (1.6)",
}


def check_coverage(claims):
    """The other direction, on claims/specs.tsv's rows: every number the
    registry assigns is claimed, in every space but UNCLAIMED_SPACES. A
    row that names its numbers one by one needs each claimed, a block row
    one named claim inside it. Only assigned claims count: a reserved or
    proposed claim of an assigned number is stale, and a range rule or a
    placeholder name claims nothing. Returns a list of findings."""
    have = {}
    for c in claims:
        if (c["doc"] in SKIP_DOCS or c["status"] != "assigned"
                or not _token(c["name"])):
            continue
        key = SPACE_ALIASES.get(c["space"], c["space"])
        if c["name"].startswith("CONSENSUS:"):
            key = "consensusKey"
        r = _num(c["number"])
        if r is None:
            continue
        lo, hi = r
        if key == "familyGroup" and c["space"] == "schemaId":
            lo, hi = lo >> 8, hi >> 8
        have.setdefault(key, []).append((lo, hi))
    found = []
    for key in UNCLAIMED_SPACES:
        if rows_of(key) is None:
            found.append("%s: in UNCLAIMED_SPACES, not a space" % key)
        elif key in have:
            found.append("%s: in UNCLAIMED_SPACES, but claimed" % key)
    for key, _, width, _, rows in SPACES:
        if key in UNCLAIMED_SPACES:
            continue
        got = have.get(key, [])
        for row in rows:
            lo, hi, st, own, text = row
            if st != A:
                continue
            if lo == hi or names_of(row):
                xs = [x for x in range(lo, hi + 1)
                      if not any(a <= x <= b for a, b in got)]
            elif any(a <= hi and lo <= b for a, b in got):
                xs = []
            else:
                xs = [lo]
            for x in xs:
                found.append("%s %s (%s, %s): assigned, and no row of "
                             "claims/specs.tsv claims it" % (
                                 key, fmt(key, width, x, x), text[:40], own))
    return found


if __name__ == "__main__":
    if sys.argv[1:2] == ["markdown"]:
        sys.stdout.write(markdown())
    elif sys.argv[1:2] == ["check"]:
        print("registry: %d rows" % self_check())
        f = check_claims(load_claims(sys.argv[2:]))
        f += check_coverage(load_claims([SPECS_CLAIMS]))
        for x in f:
            print(x)
        print("%d findings" % len(f))
        sys.exit(1 if f else 0)
    else:
        print(__doc__)
