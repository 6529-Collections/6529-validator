//! State keys (CHAIN-SPEC §4.1, §4.3): `stateKey = uint16 family ||
//! CE(key fields)`, fixed-width fields, and a string only as Handle's one
//! field. Group 0x0C sits under registrationRoot; every other family under
//! appStateRoot.
//!
//! Every family of rule version 1 has a builder here, so execution and the
//! tests spell keys one way; `records` holds the same families' schemas,
//! and its tests check each builder against them.

use chain_tx::hash::B32;

use crate::tree::RootClass;

/// Family IDs of rule version 1 (CHAIN-SPEC §4.3).
pub mod family {
    pub const META: u16 = 0x0001;
    pub const NUMBER_COUNTER: u16 = 0x0003;
    pub const NUMBER_TO_ID: u16 = 0x0004;
    pub const ID_TO_NUMBER: u16 = 0x0005;
    pub const PRINCIPAL: u16 = 0x0101;
    pub const ADDRESS_BINDING: u16 = 0x0102;
    pub const PRINCIPAL_ADDRESS: u16 = 0x0103;
    pub const PROFILE: u16 = 0x0104;
    pub const HANDLE: u16 = 0x0105;
    /// P31's Statement, a profile statement's commitment (D192).
    pub const STATEMENT: u16 = 0x0106;
    pub const LEGACY_ID: u16 = 0x0108;
    pub const ACCOUNT_POLICY: u16 = 0x0109;
    pub const PROPOSAL: u16 = 0x010B;
    pub const APPROVAL: u16 = 0x010C;
    pub const BINDING_SCAN: u16 = 0x010D;
    pub const APPROVAL_AT: u16 = 0x010E;
    pub const PROPOSAL_COUNT: u16 = 0x010F;
    pub const BOUND_AT: u16 = 0x010A;
    pub const HOLD: u16 = 0x0110;
    pub const KEEP: u16 = 0x0111;
    pub const LEFT: u16 = 0x0112;
    pub const MERGE_WORK: u16 = 0x0113;
    // P61 1.14, rule version 6 (identities on the chain): native
    // membership's wait and log, the import's cursor, and NFTDelegation's
    // records moved to the chain with their two indexes.
    pub const LEFT_AT: u16 = 0x0114;
    pub const IDENTITY_IMPORT: u16 = 0x0115;
    // Never written by any rule version; kept so 0x0116 is never reused.
    pub const XTDH_STANDING: u16 = 0x0116;
    pub const MEMBERSHIP_LOG: u16 = 0x0117;
    pub const MEMBERSHIP_DAY: u16 = 0x0118;
    // The identity lead's ruling of 22 Nov (with plumbing and the TDH
    // lane): the identity import's day C, the file's tdhDay, B_T and the
    // file hash, in state, so the TDH switch reads them there.
    pub const IDENTITY_SWITCH: u16 = 0x0119;
    // P61, identity merges (rule version 10): the chain's queue of the
    // merges the rating scan has met.
    pub const MERGE_DUE_AT: u16 = 0x011B;
    pub const MERGE_DUE_QUEUE: u16 = 0x011C;
    // The identity control rule (the identity control row): a pending
    // control change, and an identity's list of them.
    pub const CONTROL_CHANGE: u16 = 0x011D;
    pub const CONTROL_PENDING: u16 = 0x011E;
    pub const DELEGATION: u16 = 0x0120;
    pub const DELEGATION_BY_DELEGATE: u16 = 0x0121;
    pub const DELEGATION_BY_COLLECTION: u16 = 0x0122;
    pub const FEE_SPEND: u16 = 0x0130;
    // P61, rule version 8: when an identity last claimed a handle.
    pub const HANDLE_CLAIM_AT: u16 = 0x0132;
    // P61's identity extras (E15): the one name an identity may take back.
    pub const HANDLE_TAKE_BACK: u16 = 0x0133;
    // Rule version 12: the account that may hold an identity's
    // validator seat.
    pub const VALIDATOR_SEAT: u16 = 0x0134;
    // Shared account rule changes by proposal (rule version 15, proposed):
    // a rule-change proposal's policy, and the keys a member's approval
    // signed with.
    pub const PROPOSAL_ACTION: u16 = 0x013A;
    pub const APPROVAL_KEYS: u16 = 0x013B;
    // The network account and the Main Stage (rule version 19): a NETWORK
    // proposal's votes, one bit a roster index of its snapshot.
    pub const NETWORK_VOTES: u16 = 0x013D;
    pub const SESSION_KEY: u16 = 0x0201;
    pub const NONCE: u16 = 0x0202;
    /// Messaging devices (P61 "Messaging devices and records", rule version
    /// 18, proposed): P31's MlsDevice, a session key's messaging device,
    /// keyed by the identity and the key.
    pub const MLS_DEVICE: u16 = 0x0205;
    pub const CAPABILITY: u16 = 0x0301;
    pub const AUTH_GRANT_SEEN: u16 = 0x0304;
    // P61 1.15 and 1.16, rule version 7 (waves, groups and decisions on the
    // chain): P31's families with P61's layouts, and the new ones.
    pub const GROUP: u16 = 0x0401;
    pub const GROUP_DEF: u16 = 0x0402;
    pub const ROLE_GRANT: u16 = 0x0403;
    pub const GROUP_MEMBER: u16 = 0x0404;
    pub const WAVE: u16 = 0x0501;
    pub const WAVE_POLICY: u16 = 0x0502;
    /// P61 "Private groups": P31's KeyEpoch, PrivateGroup
    /// and ProposalEntry with P61's layouts, and the new WaveGroup and
    /// GroupMark.
    pub const KEY_EPOCH: u16 = 0x0503;
    // P61 "Curation" (proposed, opened by rule version 18's row): P31's
    // two families with P61's layouts.
    pub const CURATION: u16 = 0x0504;
    pub const CURATION_ENTRY: u16 = 0x0505;
    /// Public post references held in curations.
    pub const CURATION_POST: u16 = 0x050E;
    pub const MODERATION: u16 = 0x0506;
    pub const PRIVATE_GROUP: u16 = 0x0509;
    pub const PROPOSAL_ENTRY: u16 = 0x050A;
    pub const WAVES_IMPORT: u16 = 0x050B;
    pub const WAVE_GROUP: u16 = 0x050C;
    pub const GROUP_MARK: u16 = 0x050D;
    pub const DECISION: u16 = 0x0601;
    pub const PAUSE: u16 = 0x0602;
    pub const ENTRY: u16 = 0x0603;
    pub const ENTRY_HISTORY: u16 = 0x0604;
    pub const AUTHOR_ENTRIES: u16 = 0x0605;
    pub const VOTE: u16 = 0x0607;
    pub const VOTER_BUDGET: u16 = 0x0609;
    pub const RESULT: u16 = 0x060A;
    pub const POLL: u16 = 0x060B;
    pub const POLL_BALLOT: u16 = 0x060C;
    pub const DECISION_POLICY: u16 = 0x060D;
    pub const VOTE_AT: u16 = 0x060E;
    pub const VOTER_AT: u16 = 0x060F;
    pub const DECISION_ENTRY_AT: u16 = 0x0610;
    pub const VOTE_REDUCE: u16 = 0x0611;
    pub const VOTE_SCAN: u16 = 0x0612;
    pub const POLL_COUNT: u16 = 0x0613;
    pub const PAUSE_AT: u16 = 0x0614;
    /// P61 "Decision export" (rule version 18): a decision's export
    /// settings by version, and its last version.
    pub const DECISION_EXPORT: u16 = 0x0615;
    pub const DECISION_EXPORT_HEAD: u16 = 0x0616;
    /// P61 "Submission edits: rule version 17": the entry an edit made in
    /// an EDITED entry's place.
    pub const ENTRY_EDITED_TO: u16 = 0x0617;
    pub const RATING: u16 = 0x0701;
    pub const RATING_BY_TARGET: u16 = 0x0702;
    pub const RATER_BUDGET: u16 = 0x0703;
    pub const RATING_TOTAL: u16 = 0x0704;
    pub const CATEGORY: u16 = 0x0705;
    pub const RATING_AT: u16 = 0x0706;
    pub const RATER_AT: u16 = 0x0707;
    pub const RATING_SCAN: u16 = 0x0708;
    pub const RATING_REDUCE: u16 = 0x0709;
    /// P61 1.15: the raters of a rating matter past RatingScan's two.
    pub const RATER_COUNT: u16 = 0x070A;
    // P65 (the pTDH row): proxy TDH's grants, their out and in totals, the
    // holders' summaries, the day lists, the grant scan and its reduction,
    // and P69 5.8's lent-cut queue (P65 section 3).
    pub const PTDH_SCOPE: u16 = 0x0810;
    pub const PTDH_GRANT: u16 = 0x0811;
    pub const PTDH_GRANT_AT: u16 = 0x0812;
    pub const PTDH_BY_GRANTEE: u16 = 0x0813;
    pub const PTDH_OUT: u16 = 0x0814;
    pub const PTDH_IN: u16 = 0x0815;
    pub const PTDH_HOLDER: u16 = 0x0816;
    pub const PTDH_NARROW_AT: u16 = 0x0817;
    pub const PTDH_LIST: u16 = 0x0818;
    pub const PTDH_LIST_COUNT: u16 = 0x0819;
    pub const PTDH_GRANTOR_AT: u16 = 0x081A;
    pub const PTDH_SCAN: u16 = 0x081B;
    pub const PTDH_REDUCE: u16 = 0x081C;
    pub const LENT_CUT: u16 = 0x081D;
    pub const LENT_CUT_AT: u16 = 0x081E;
    pub const BALANCE: u16 = 0x0901;
    pub const ASSET: u16 = 0x0902;
    pub const SPEND_ALLOWANCE: u16 = 0x0903;
    pub const RECEIVABLE: u16 = 0x0904;
    pub const PENDING: u16 = 0x0905;
    pub const PENDING_COUNT: u16 = 0x0906;
    pub const PAYOUT_ROUTE: u16 = 0x0907;
    pub const SETTLE_CURSOR: u16 = 0x0910;
    pub const AWARD_DAY: u16 = 0x0911;
    pub const KEY_DAY: u16 = 0x0912;
    pub const KEY_DAY_AT: u16 = 0x0913;
    pub const SETTLE_ACCOUNT: u16 = 0x0914;
    pub const SETTLE_ACCOUNT_AT: u16 = 0x0915;
    pub const BUCKET: u16 = 0x0916;
    pub const BUCKET_AT: u16 = 0x0917;
    pub const INCIDENT: u16 = 0x0918;
    pub const AWARD_DELIVERY: u16 = 0x0919;
    pub const CURRENCY_SWITCH: u16 = 0x091A;
    // Move 4 (the reference, 7.5): a walk of more than one day, each
    // later day's splits, and the off-roster list.
    pub const SETTLE_RANGE: u16 = 0x091B;
    pub const DAY_SPLITS: u16 = 0x091C;
    pub const OFF_ROSTER_AT: u16 = 0x091D;
    pub const OFF_ROSTER_ACCOUNT: u16 = 0x091E;
    pub const OFF_ROSTER_WALK: u16 = 0x091F;
    // 7.4 under vestRule 2 (rule version 3, D181): a
    // bucket's linear entries and FORFEIT_POOL's.
    pub const VEST_ENTRIES: u16 = 0x0920;
    pub const FORFEIT_ENTRIES: u16 = 0x0921;
    // Rule version 5's award rule (OWNER-4, D185): the keys that attested a
    // root of a TDH day, by award day, with a counted list so the settle's
    // start deletes every mark of a day.
    pub const ATTEST_DAY: u16 = 0x0922;
    pub const KEY_ATTEST_AT: u16 = 0x0923;
    pub const KEY_ATTEST: u16 = 0x0924;
    // Rule version 18 (P61 1.31, "Decision export and delivery jobs"; 3.6):
    // the switch's bound for its phase 7, the outbox's indexes with jobs.
    pub const SWITCH_JOBS: u16 = 0x0925;
    // Rule version 13's marks' clean-up (P61 7.5,
    // proposed there): the next award day whose marks go, and how many of
    // them have gone.
    pub const MARK_CLEAN: u16 = 0x0928;
    /// A fee allowance and a beneficiary's use of it (P61 "Fee sponsors:
    /// rule version 11"), P31's families in P61's layout.
    pub const SPONSOR_ALLOWANCE: u16 = 0x0A01;
    pub const SPONSOR_USE: u16 = 0x0A02;
    pub const FEE_MARKET: u16 = 0x0A05;
    pub const FEE_SHARE: u16 = 0x0A06;
    pub const FEE_SHARES: u16 = 0x0A07;
    /// An escrow (P61 "Escrow: rule version 11"), P31's family.
    pub const ESCROW: u16 = 0x0B01;
    // Rule version 12 (catalogue F.1): a created asset's creator, offered
    // controller, creation time and metadata, beside its Asset record.
    pub const ASSET_META: u16 = 0x1701;
    // Rule version 12 (catalogue NF1.2): the 6529 NFT's collections, works,
    // holdings, classes, units, covenants, splits, owned counters and
    // original seals. A holding's and an owned counter's holder is an
    // address word.
    pub const COLLECTION: u16 = 0x1702;
    pub const WORK: u16 = 0x1703;
    pub const HOLDING: u16 = 0x1704;
    pub const NFT_CLASS: u16 = 0x1710;
    pub const UNIT: u16 = 0x1711;
    pub const BLOB: u16 = 0x1730;
    pub const BLOB_CHUNK: u16 = 0x1731;
    pub const COUNT: u16 = 0x1738;
    pub const BLOB_AT: u16 = 0x1770;
    pub const SCRIPT_SET: u16 = 0x1732;
    pub const MACHINE: u16 = 0x1735;
    pub const CONS_EVENT: u16 = 0x173A;
    pub const ATTESTATION: u16 = 0x173B;
    pub const ATTEST_LIST: u16 = 0x173C;
    pub const ATTEST_BY: u16 = 0x173D;
    pub const CATALOGUE: u16 = 0x173E;
    pub const CATALOGUE_AT: u16 = 0x173F;
    pub const UNIT_HOLD: u16 = 0x1740;
    pub const LOAN_CLOCK: u16 = 0x1B4D;
    pub const PENDING_TRANSFER_QUANTITY: u16 = 0x1B4E;
    pub const LOAN_PRIOR_OWNER: u16 = 0x1B4F;
    pub const UNIT_RIGHTS: u16 = 0x1742;
    pub const CLASS_TERMS: u16 = 0x1741;
    pub const COMPOSE: u16 = 0x1745;
    pub const RECIPE: u16 = 0x1746;
    pub const CITATIONS: u16 = 0x1747;
    pub const WALLET_POOL_COLLECTION: u16 = 0x1749;
    pub const WALLET_HOLDING_BOOK: u16 = 0x174A;
    pub const ATTESTOR_SET: u16 = 0x1767;
    pub const CLASS_WORLD: u16 = 0x1768;
    pub const CUSTODY: u16 = 0x1769;
    pub const COVENANT: u16 = 0x1712;
    // Its held sends (catalogue NF1.4): a receipt, and the open receipts
    // an address sent or receives.
    pub const RECEIPT: u16 = 0x1713;
    pub const RECEIPT_COUNT: u16 = 0x1714;
    pub const SPLIT: u16 = 0x1715;
    pub const OWNED: u16 = 0x1716;
    pub const ORIGINAL_SEAL: u16 = 0x1717;
    // Rule version 14 (catalogue NF2.2, cleared by a batch auction): a
    // stored order, a maker's count, and the block's held fills, which the
    // clearing step deletes. A maker and a buyer are address words.
    pub const ORDER: u16 = 0x1705;
    pub const MAKER_ORDERS: u16 = 0x1706;
    pub const SALE: u16 = 0x1722;
    pub const OPEN_SALES: u16 = 0x1724;
    pub const FILL: u16 = 0x1729;
    pub const FILL_LIST: u16 = 0x172A;
    pub const FILL_LIST_AT: u16 = 0x172B;
    // Rule version 18 (P61 "6529 NFT content changes: rule version 18", its
    // records; proposed numbers): a creator's standing renounce of a power,
    // a PROPOSE work's offered versions, the version a holder's pooled
    // units of a class show, and a work's Care record. A holder is an
    // address word.
    pub const STANDING: u16 = 0x171A;
    pub const CONTENT_VERSION: u16 = 0x1736;
    pub const HOLDING_VERSION: u16 = 0x1737;
    pub const CARE: u16 = 0x1739;
    // Rule version 19 (P61 "Pools"): a pool, its pair's index at a fee, a
    // wallet's last swap in a pool, and the block's held swaps.
    pub const POOL: u16 = 0x1801;
    pub const POOL_PAIR: u16 = 0x1802;
    pub const SWAP: u16 = 0x1803;
    pub const SWAP_LIST: u16 = 0x1804;
    pub const SWAP_LIST_AT: u16 = 0x1805;
    pub const TDH_DAY: u16 = 0x0D03;
    // Rule version 5 (one chain, design 2.3): TDH attestations' tallies,
    // each key's record, the root past the bar, the agreed history pair,
    // and the clean-up's index. Written only from rule version 5.
    pub const TDH_TALLY: u16 = 0x0D05;
    pub const TDH_HIST_TALLY: u16 = 0x0D06;
    pub const TDH_KEY_ROOT: u16 = 0x0D07;
    pub const TDH_PASSED: u16 = 0x0D08;
    pub const TDH_HISTORY: u16 = 0x0D09;
    pub const TDH_ROUND: u16 = 0x0D0A;
    pub const TDH_KEY_AT: u16 = 0x0D0B;
    pub const TDH_CLEAN: u16 = 0x0D0C;
    // Rule version 13 (P61 "Ethereum input", "Reading Ethereum by proof"):
    // group 0x0E, P31's "Ethereum inputs". P31's EthHeader and EthInput
    // with the catalogue's fields, the proofs' records, and the head
    // attestations' tallies, rounds, roots and clean-up list.
    pub const ETH_HEADER: u16 = 0x0E01;
    pub const ETH_INPUT: u16 = 0x0E05;
    pub const ETH_STEP: u16 = 0x0E07;
    pub const ETH_ACCOUNT: u16 = 0x0E08;
    pub const ETH_SLOT: u16 = 0x0E09;
    pub const ETH_LOG: u16 = 0x0E0A;
    pub const ETH_LEAF: u16 = 0x0E0C;
    pub const ETH_TALLY: u16 = 0x0E0D;
    pub const ETH_ROUND: u16 = 0x0E0E;
    pub const ETH_ROOT_AT: u16 = 0x0E0F;
    pub const ETH_CLEAN: u16 = 0x0E10;
    // Rule version 18 (P61 1.24, "Listed contracts on the Ethereum input"): a
    // listed contract's line, the line an address has, and the delivery's
    // place.
    pub const ETH_LINE: u16 = 0x0E06;
    pub const ETH_LINE_OF: u16 = 0x0E0B;
    pub const ETH_DELIVER: u16 = 0x0E11;
    // Rule version 18 (P61 1.25, "Outbox"): group 0x0F, P31's "outbox". An
    // entry, the outbox's count, and a register's last deadline.
    pub const OUTBOX_ENTRY: u16 = 0x0F01;
    pub const OUTBOX_STATE: u16 = 0x0F03;
    pub const OUTBOX_REGISTER: u16 = 0x0F05;
    // Rule version 19 ("The network account and the Main Stage"): the
    // decision the NETWORK account names the Main Stage, a singleton.
    pub const MAIN_STAGE: u16 = 0x0F06;
    // Rule version 18 (P61 1.31, "Decision export and delivery jobs"): a
    // result's export and an entry's jobs (group 0x0F), and a delivery job
    // (P31's DeliveryJob, never written before, with P61's layout).
    pub const RESULT_EXPORT: u16 = 0x0F08;
    pub const ENTRY_JOBS: u16 = 0x0F09;
    pub const DELIVERY_JOB: u16 = 0x0B02;
    pub const HASH_LOCK: u16 = 0x0B03;
    pub const PERSONAL_LOCK: u16 = 0x0B04;
    pub const STANDING_RETIREMENT: u16 = 0x0B1A;
    pub const STANDING_PAY: u16 = 0x0B10;
    pub const SEAT: u16 = 0x0B11;
    pub const SEAT_OF: u16 = 0x0B12;
    pub const STORE: u16 = 0x0B13;
    pub const STORE_HOLDING: u16 = 0x0B14;
    pub const DAY_SEEDS: u16 = 0x0B15;
    pub const SEED_CURSOR: u16 = 0x0B16;
    pub const PROVEN_DAY: u16 = 0x0B17;
    pub const PARTICIPANT: u16 = 0x0B18;
    pub const PARTICIPANT_OF: u16 = 0x0B19;
    pub const STORE_CREATE_RECEIPT: u16 = 0x0B1B;
    // Rule version 18 (P61 1.26, "Bridge"): group 0x16, the bridge's. A line, a
    // transfer in flight, a contract's line, the bridge's counts, and a
    // deposit not credited.
    pub const BRIDGE_LINE: u16 = 0x1601;
    pub const BRIDGE_TRANSFER: u16 = 0x1602;
    pub const BRIDGE_CONTRACT: u16 = 0x1603;
    pub const BRIDGE_STATE: u16 = 0x1605;
    pub const BRIDGE_SKIP: u16 = 0x1606;
    pub const OUTBOUND_AUTHORIZATION: u16 = 0x1608;
    pub const QUEUE: u16 = 0x1101;
    pub const QUEUE_ITEM: u16 = 0x1102;
    pub const WORK_CURSOR: u16 = 0x1103;
    pub const QUEUE_BUCKET: u16 = 0x1104;
    // The AI row (P61 1.17): 6529 AI's providers and their
    // serving keys, in group 0x12, the app tree.
    pub const PROVIDER: u16 = 0x1202;
    pub const SERVING_KEY: u16 = 0x1203;
    pub const ANCHOR: u16 = 0x1205;
    pub const SERVING_KEY_OWNER: u16 = 0x1211;
    // 6529 AI's part A, the model list: an entry for a model or an agent
    // image, in group 0x12, the app tree.
    pub const MODEL_ENTRY: u16 = 0x1201;
    // 6529 AI's paid channels (rule version 15, proposed): a channel, in
    // group 0x12, the app tree.
    pub const CHANNEL: u16 = 0x1204;
    pub const CHANNEL_COMMITMENT: u16 = 0x1212;
    pub const WALLET_COMMITMENT: u16 = 0x1213;
    pub const PAYER_CONVERSION: u16 = 0x1214;
    pub const PROVIDER_BOND: u16 = 0x1215;
    pub const CHANNEL_PAY_KEYS: u16 = 0x1216;
    pub const PAYMENT_RETIRE_HEAD: u16 = 0x1217;
    pub const PAYMENT_RETIRE_LINK: u16 = 0x1218;
    pub const REDEEMED_TICKET: u16 = 0x121A;
    pub const DEPOSIT_ESCROW: u16 = 0x1219;
    pub const HALT_CLOCK: u16 = 0x1243;
    // Founder-run champions (rule version 17): a champion and
    // its knowledge stores, in the champions' group 0x14, the app tree.
    pub const CHAMPION: u16 = 0x1401;
    pub const CHAMPION_STORE: u16 = 0x1423;
    // Every champion in order of creation, and the daily champion pass's
    // singleton (6529 AI's page; the spec's reference uses the
    // same numbers).
    pub const CHAMPION_AT: u16 = 0x1425;
    pub const CHAMPION_SCAN: u16 = 0x1426;
    // Champion key creation on the chain (rule version 18, proposed): a
    // champion's release, each term's key and the last list sent, in the
    // champions' group.
    pub const CHAMPION_RELEASE: u16 = 0x1427;
    pub const CHAMPION_TERM_KEY: u16 = 0x1428;
    pub const RUNNER_OPT_IN: u16 = 0x1404;
    pub const WATCHER: u16 = 0x140B;
    pub const EXECUTOR: u16 = 0x140C;
    pub const MANDATE: u16 = 0x140F;
    pub const FOUNDER_RESIGNATION: u16 = 0x142A;
    pub const CHAMPION_LIST_LAST: u16 = 0x1429;
    pub const RANDAO_STATE: u16 = 0x0C10;
    pub const RANDAO_MIX: u16 = 0x0C11;
    // CHAIN-SPEC section 8, under registrationRoot.
    pub const VALIDATOR_AUTH: u16 = 0x0C12;
    pub const KEY_AUTH: u16 = 0x0C13;
    pub const KEY_AUTH_AT: u16 = 0x0C14;
    pub const CANDIDATE_AT: u16 = 0x0C15;
    pub const ROSTER_SCAN: u16 = 0x0C16;
    pub const ROSTER: u16 = 0x0C17;
    pub const CHECKPOINT: u16 = 0x0C18;
    pub const PARTICIPATION: u16 = 0x0C19;
    pub const FINALITY: u16 = 0x0C1A;
    pub const FAULT_DAY: u16 = 0x0C1B;
    pub const FAULT_RAISE: u16 = 0x0C1C;
    // Move 2: 8.5's staged evidence, each record
    // living 1,024 slots.
    pub const FOREIGN_KEY: u16 = 0x0C1D;
    pub const EVIDENCE_PART: u16 = 0x0C1E;
    pub const STAGED_AT: u16 = 0x0C1F;
    pub const STAGED_SCAN: u16 = 0x0C20;
    // Move 3: an admitted account's NAMED keys and
    // wallets, and the lapse sweep under way (8.1); the fix's
    // marks of its lapsed entries.
    pub const ACCOUNT_KEYS: u16 = 0x0C21;
    pub const LAPSE_SWEEP: u16 = 0x0C22;
    pub const LAPSE_BITS: u16 = 0x0C23;
    // the reference: rule version 2's join rules' AuthSource (8.1).
    pub const AUTH_SOURCE: u16 = 0x0C24;
    // Rule version 12: the fence's cursor over the candidate
    // list.
    pub const FENCE_SCAN: u16 = 0x0C27;
    pub const ROSTER_HANDOVER: u16 = 0x0C29;
}

/// The family of a state key, or `None` for a key under two bytes.
pub fn family_of(key: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(key.get(..2)?.try_into().ok()?))
}

/// The tree a key lives in: group 0x0C under registrationRoot, everything
/// else under appStateRoot.
pub fn class_of(key: &[u8]) -> RootClass {
    match family_of(key) {
        Some(f) if f >> 8 == 0x0C => RootClass::Registration,
        _ => RootClass::App,
    }
}

/// A key builder: the family, then each field in order.
#[derive(Clone, Debug)]
pub struct KeyBuilder(Vec<u8>);

impl KeyBuilder {
    pub fn new(family: u16) -> KeyBuilder {
        let mut v = Vec::with_capacity(2 + 104);
        v.extend_from_slice(&family.to_be_bytes());
        KeyBuilder(v)
    }

    pub fn u8(mut self, x: u8) -> KeyBuilder {
        self.0.push(x);
        self
    }

    pub fn u16(mut self, x: u16) -> KeyBuilder {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }

    pub fn u32(mut self, x: u32) -> KeyBuilder {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }

    pub fn u64(mut self, x: u64) -> KeyBuilder {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }

    pub fn b32(mut self, x: &B32) -> KeyBuilder {
        self.0.extend_from_slice(x);
        self
    }

    pub fn bytes_n(mut self, x: &[u8]) -> KeyBuilder {
        self.0.extend_from_slice(x);
        self
    }

    /// A string, CE-encoded with its length: allowed only as the last field.
    /// The caller keeps it within its field's bound; `handle` does.
    pub fn string_last(mut self, s: &str) -> Vec<u8> {
        self.0.extend_from_slice(&(s.len() as u32).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
        self.0
    }

    pub fn build(self) -> Vec<u8> {
        self.0
    }
}

/// Holder kinds of the Balance key (CHAIN-SPEC §1.6): whoever holds an
/// amount, the protocol's own pools and locks included, so conservation
/// can be stated per kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum HolderKind {
    Principal = 1,
    /// An address word: awards and transfers to an address with no binding.
    Address = 2,
    /// A validator account's awards still to vest.
    Unvested = 3,
    /// A validator account's fees, accrued per block, credited once a day.
    FeeAccrual = 4,
    /// Held money, by the holding object's id: an escrow's or a fee
    /// allowance's held balance, a merge's reserve. Reserved until a rule
    /// version opens it (`Rules::held_money`); chain-exec's `held_money`
    /// alone writes it.
    Escrow = 5,
    Bond = 6,
    Channel = 7,
    PayerDeposit = 8,
    TicketReserve = 9,
    AuditPool = 10,
    /// A protocol pool, `SystemAccount(name)`, such as the forfeit pool.
    System = 11,
    AuditorBond = 12,
    ChallengeDeposit = 13,
    AppealDeposit = 14,
    /// A pending credit, by its id (CHAIN-SPEC 1.10).
    Pending = 15,
    /// A bridge line's lock, by its lineId (P61 1.26, "Bridge", rule
    /// version 18): on a LOCKED line every amount locked and not returned,
    /// released or destroyed; on an ESCROWED line the withdrawals in flight.
    BridgeLock = 21,
    /// A pool's reserves, by the poolId (P61 "Pools", rule version 19): the
    /// pool's two assets, and inside a block its held swaps' inputs.
    PoolReserve = 23,
    /// A pool's locked shares, by the poolId: the minimum liquidity, which
    /// nothing debits.
    PoolLocked = 24,
    /// An account's claimable awards, by the account (CHAIN-SPEC 1.13,
    /// 3.6): what AWARD_CLAIM pays from, in the currency in force.
    Claimable = 27,
}

impl HolderKind {
    pub fn from_u8(v: u8) -> Option<HolderKind> {
        use HolderKind::*;
        Some(match v {
            1 => Principal,
            2 => Address,
            3 => Unvested,
            4 => FeeAccrual,
            5 => Escrow,
            6 => Bond,
            7 => Channel,
            8 => PayerDeposit,
            9 => TicketReserve,
            10 => AuditPool,
            11 => System,
            12 => AuditorBond,
            13 => ChallengeDeposit,
            14 => AppealDeposit,
            15 => Pending,
            21 => BridgeLock,
            23 => PoolReserve,
            24 => PoolLocked,
            27 => Claimable,
            _ => return None,
        })
    }

    /// The kinds rule version 1 opens; a record of any other kind is
    /// invalid until a rule version opens it.
    pub fn open_in_v1(self) -> bool {
        use HolderKind::*;
        matches!(self, Principal | Address | Unvested | FeeAccrual | System | Pending | Claimable)
    }
}

/// `Meta`, the singleton.
pub fn meta() -> Vec<u8> {
    KeyBuilder::new(family::META).build()
}

/// `NumberCounter[kind, scope]`.
pub fn number_counter(kind: u8, scope: &B32) -> Vec<u8> {
    KeyBuilder::new(family::NUMBER_COUNTER).u8(kind).b32(scope).build()
}

/// `NumberToId[kind, scope, number]`.
pub fn number_to_id(kind: u8, scope: &B32, number: u64) -> Vec<u8> {
    KeyBuilder::new(family::NUMBER_TO_ID).u8(kind).b32(scope).u64(number).build()
}

/// `IdToNumber[kind, scope, id]`.
pub fn id_to_number(kind: u8, scope: &B32, id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ID_TO_NUMBER).u8(kind).b32(scope).b32(id).build()
}

pub fn principal(id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PRINCIPAL).b32(id).build()
}

pub fn address_binding(address: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::ADDRESS_BINDING).bytes_n(address).build()
}

pub fn principal_address(principal: &B32, address: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::PRINCIPAL_ADDRESS).b32(principal).bytes_n(address).build()
}

pub fn profile(principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PROFILE).b32(principal).build()
}

/// `Statement[(principalId, statementId)]` (0x0106): a profile statement's
/// commitment in one of the principal's 64 slots, `statementId` the slot's
/// `DerivedId(principalId, slot, 0x0106)` (D192).
pub fn statement(principal: &B32, statement_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::STATEMENT).b32(principal).b32(statement_id).build()
}

/// `Handle[handle]`. A handle is at most 15 bytes (`string<=15`); a longer
/// one has no key, and this panics, as for any key built out of bounds.
pub fn handle(handle: &str) -> Vec<u8> {
    assert!(handle.len() <= 15, "a handle key over 15 bytes");
    KeyBuilder::new(family::HANDLE).string_last(handle)
}

/// `LegacyId[kind, uuid]`: kind 1 is a 6529.io profile.
pub fn legacy_id(kind: u8, uuid: &[u8; 16]) -> Vec<u8> {
    KeyBuilder::new(family::LEGACY_ID).u8(kind).bytes_n(uuid).build()
}

/// `AccountPolicy[account]`: the policy of a shared account, or of an
/// identity that holds one, and the change
/// waiting on it.
pub fn account_policy(account: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ACCOUNT_POLICY).b32(account).build()
}

/// `Proposal[proposalId]`.
pub fn proposal(proposal_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PROPOSAL).b32(proposal_id).build()
}

/// `ProposalAction[proposalId]` (rule version 15, proposed): the CE of a
/// POLICY_SET or RECOVERY_START proposal's action, read only at execution.
pub fn proposal_action(proposal_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PROPOSAL_ACTION).b32(proposal_id).build()
}

/// `ApprovalKeys[proposalId, member]` (rule version 15, proposed): the key
/// addresses member `member`'s approval signed with, while it counts.
pub fn approval_keys(proposal_id: &B32, member: u8) -> Vec<u8> {
    KeyBuilder::new(family::APPROVAL_KEYS).b32(proposal_id).u8(member).build()
}

/// `NetworkVotes[proposalId]` (rule version 19): a NETWORK proposal's
/// counted roster indices, bit i % 8 of byte i / 8 for index i.
pub fn network_votes(proposal_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::NETWORK_VOTES).b32(proposal_id).build()
}

/// An Approval's kinds (CHAIN-SPEC 1.12): an approver's principal, and its
/// snapshot-day cluster.
pub const APPROVER_PRINCIPAL: u8 = 1;
pub const APPROVER_CLUSTER: u8 = 2;

/// `Approval[proposalId, kind, id]`: a principal or a cluster that has
/// counted for a proposal.
pub fn approval(proposal_id: &B32, kind: u8, id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::APPROVAL).b32(proposal_id).u8(kind).b32(id).build()
}

/// `ApprovalAt[proposalId, i]`: a proposal's i-th approver.
pub fn approval_at(proposal_id: &B32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::APPROVAL_AT).b32(proposal_id).u32(i).build()
}

/// `ProposalCount[account, policyHash, party]`: open proposals. Party zero
/// counts the account's under a policy hash, party all ones the
/// non-members'; a creator's own count has policyHash zero (CHAIN-SPEC
/// 1.12).
pub fn proposal_count(account: &B32, policy_hash: &B32, party: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PROPOSAL_COUNT).b32(account).b32(policy_hash).b32(party).build()
}

/// `BoundAt[principalId, i]`: entry i of a principal's bound wallets
/// (CHAIN-SPEC 5.7).
pub fn bound_at(principal: &B32, i: u8) -> Vec<u8> {
    KeyBuilder::new(family::BOUND_AT).b32(principal).u8(i).build()
}

/// `Hold[principalId]`: a HELD identity (CHAIN-SPEC 5.7).
pub fn hold(principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::HOLD).b32(principal).build()
}

/// `Keep[principalId, address]`: a wallet that sent IDENTITY_KEEP this
/// round (CHAIN-SPEC 5.7).
pub fn keep(principal: &B32, address: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::KEEP).b32(principal).bytes_n(address).build()
}

/// `Left[principalId, address]`: a wallet that left a HELD identity, which
/// the rule never binds to it again until a target set holding it makes
/// it ACTIVE (CHAIN-SPEC 5.7).
pub fn left(principal: &B32, address: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::LEFT).b32(principal).bytes_n(address).build()
}

/// `MergeWork`, the singleton: the merge under way (CHAIN-SPEC 5.7).
pub fn merge_work() -> Vec<u8> {
    KeyBuilder::new(family::MERGE_WORK).build()
}

/// `MergeWork[into]` (0x0113, P61 "Identity merges: rule version 10"): the
/// merge into `into` under native membership, the family's keyed form
/// (`records::second_forms_of`), with the reserve's fields beside 5.7's
/// six. Rule set L keeps the singleton (`merge_work`).
pub fn merge_work_of(into: &B32) -> Vec<u8> {
    KeyBuilder::new(family::MERGE_WORK).b32(into).build()
}

/// `MergeDueAt[i]` (0x011B, P61 identity merges): place `i` of the chain's
/// queue of merges, naming the merge's key, the identity merged into.
pub fn merge_due_at(i: u64) -> Vec<u8> {
    KeyBuilder::new(family::MERGE_DUE_AT).u64(i).build()
}

/// `MergeDueQueue`, the singleton (0x011C, P61 identity merges): the
/// queue's `head` and `tail`.
pub fn merge_due_queue() -> Vec<u8> {
    KeyBuilder::new(family::MERGE_DUE_QUEUE).build()
}

/// `LeftAt[address]` (P61 1.14): when a wallet left an identity, and
/// which; read by IDENTITY_CREATE and IDENTITY_JOIN for the rejoin wait,
/// `rejoinWaitMs` (a day under rule version 6).
pub fn left_at(address: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::LEFT_AT).bytes_n(address).build()
}

/// `ControlChange[changeId]`: a pending control change of the identity
/// control rule.
pub fn control_change(change_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CONTROL_CHANGE).b32(change_id).build()
}

/// `ControlPending[principalId]`: an identity's pending control changes and
/// their proposers.
pub fn control_pending(principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CONTROL_PENDING).b32(principal).build()
}

/// `ValidatorSeat[principalId]` (rule version 12): the account
/// that may hold the identity's validator seat, and the height it was set.
pub fn validator_seat(principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::VALIDATOR_SEAT).b32(principal).build()
}

/// `IdentityImport`, the singleton (P61 1.14): the identity import's cursor.
pub fn identity_import() -> Vec<u8> {
    KeyBuilder::new(family::IDENTITY_IMPORT).build()
}

/// `XtdhStanding[principalId]` (0x0116): never written; kept so the family stays registered.
pub fn xtdh_standing(principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::XTDH_STANDING).b32(principal).build()
}

/// `MembershipLog`, the singleton (P61 1.14): the hash chain over every
/// binding and unbinding under native membership.
pub fn membership_log() -> Vec<u8> {
    KeyBuilder::new(family::MEMBERSHIP_LOG).build()
}

/// `MembershipDay[day]` (P61 1.14): the log as the day's first block's
/// parent left it.
pub fn membership_day(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::MEMBERSHIP_DAY).u32(day).build()
}

/// `IdentitySwitch`, the singleton: the identity import's day C, the
/// Identities v1 file's tdhDay and B_T, and its hash, written once by the
/// import's first unit; never deleted.
pub fn identity_switch() -> Vec<u8> {
    KeyBuilder::new(family::IDENTITY_SWITCH).build()
}

/// A delegation's fields, the key of `Delegation` in its order (P61 1.14):
/// scope 1 IDENTITY (holder a principal id) or 2 ADDRESS (holder an address
/// word); collection `0x8888...8888` for every collection; `token_id` zero
/// when `all_tokens` is 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DelegationKey {
    pub scope: u8,
    pub holder: B32,
    pub collection: [u8; 20],
    pub delegate: [u8; 20],
    pub use_case: u16,
    pub all_tokens: u8,
    pub token_id: B32,
}

impl DelegationKey {
    /// `Delegation[(scope, holder, collection, delegate, useCase,
    /// allTokens, tokenId)]`, 110 bytes.
    pub fn record(&self) -> Vec<u8> {
        KeyBuilder::new(family::DELEGATION)
            .u8(self.scope)
            .b32(&self.holder)
            .bytes_n(&self.collection)
            .bytes_n(&self.delegate)
            .u16(self.use_case)
            .u8(self.all_tokens)
            .b32(&self.token_id)
            .build()
    }

    /// `DelegationByDelegate[(delegate, scope, holder, collection, useCase,
    /// allTokens, tokenId)]`, presence.
    pub fn by_delegate(&self) -> Vec<u8> {
        KeyBuilder::new(family::DELEGATION_BY_DELEGATE)
            .bytes_n(&self.delegate)
            .u8(self.scope)
            .b32(&self.holder)
            .bytes_n(&self.collection)
            .u16(self.use_case)
            .u8(self.all_tokens)
            .b32(&self.token_id)
            .build()
    }

    /// `DelegationByCollection[(collection, scope, holder, delegate,
    /// useCase, allTokens, tokenId)]`, presence.
    pub fn by_collection(&self) -> Vec<u8> {
        KeyBuilder::new(family::DELEGATION_BY_COLLECTION)
            .bytes_n(&self.collection)
            .u8(self.scope)
            .b32(&self.holder)
            .bytes_n(&self.delegate)
            .u16(self.use_case)
            .u8(self.all_tokens)
            .b32(&self.token_id)
            .build()
    }
}

/// `Delegation[(scope, holder, collection, delegate, useCase, allTokens,
/// tokenId)]`: `DelegationKey::record` by its fields.
pub fn delegation(
    scope: u8,
    holder: &B32,
    collection: &[u8; 20],
    delegate: &[u8; 20],
    use_case: u16,
    all_tokens: u8,
    token_id: &B32,
) -> Vec<u8> {
    DelegationKey {
        scope,
        holder: *holder,
        collection: *collection,
        delegate: *delegate,
        use_case,
        all_tokens,
        token_id: *token_id,
    }
    .record()
}

/// `DelegationByDelegate[(delegate, scope, holder, collection, useCase,
/// allTokens, tokenId)]`.
pub fn delegation_by_delegate(
    delegate: &[u8; 20],
    scope: u8,
    holder: &B32,
    collection: &[u8; 20],
    use_case: u16,
    all_tokens: u8,
    token_id: &B32,
) -> Vec<u8> {
    DelegationKey {
        scope,
        holder: *holder,
        collection: *collection,
        delegate: *delegate,
        use_case,
        all_tokens,
        token_id: *token_id,
    }
    .by_delegate()
}

/// `DelegationByCollection[(collection, scope, holder, delegate, useCase,
/// allTokens, tokenId)]`.
pub fn delegation_by_collection(
    collection: &[u8; 20],
    scope: u8,
    holder: &B32,
    delegate: &[u8; 20],
    use_case: u16,
    all_tokens: u8,
    token_id: &B32,
) -> Vec<u8> {
    DelegationKey {
        scope,
        holder: *holder,
        collection: *collection,
        delegate: *delegate,
        use_case,
        all_tokens,
        token_id: *token_id,
    }
    .by_collection()
}

// ------------------------------------------- rule version 7 (P61 1.15, 1.16)

/// `Group[groupId]` (1.15): a group's current version and controller.
pub fn group(group_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::GROUP).b32(group_id).build()
}

/// `GroupDef[(groupId, version)]` (1.15): every version of a group's
/// definition, kept for good.
pub fn group_def(group_id: &B32, version: u32) -> Vec<u8> {
    KeyBuilder::new(family::GROUP_DEF).b32(group_id).u32(version).build()
}

/// `RoleGrant[(scopeId, role, principalId)]` (1.15): a role in a wave.
pub fn role_grant(scope_id: &B32, role: u8, principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ROLE_GRANT).b32(scope_id).u8(role).b32(principal).build()
}

/// `GroupMember[(groupId, version, list, kind, value)]` (1.15), presence: a
/// member of a stored list (1 INCLUDE, 2 EXCLUDE) of one version.
pub fn group_member(group_id: &B32, version: u32, list: u8, kind: u8, value: &B32) -> Vec<u8> {
    KeyBuilder::new(family::GROUP_MEMBER).b32(group_id).u32(version).u8(list).u8(kind).b32(value).build()
}

/// `Wave[waveId]` (1.15).
pub fn wave(wave_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WAVE).b32(wave_id).build()
}

/// `WavePolicy[(waveId, version)]` (1.15): every version of a wave's groups.
pub fn wave_policy(wave_id: &B32, version: u32) -> Vec<u8> {
    KeyBuilder::new(family::WAVE_POLICY).b32(wave_id).u32(version).build()
}

/// `Moderation[(scopeId, subjectId)]` (1.15).
pub fn moderation(scope_id: &B32, subject_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::MODERATION).b32(scope_id).b32(subject_id).build()
}

/// `Curation[curationId]` (P61 "Curation"): a wave's curation, its curators,
/// document, place and status.
pub fn curation(curation_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CURATION).b32(curation_id).build()
}

/// `CurationEntry[(curationId, itemId)]` (P61 "Curation"): one item of a
/// curation, its place and version. A curation's items share the prefix of
/// its `curationId`.
pub fn curation_entry(curation_id: &B32, item_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CURATION_ENTRY).b32(curation_id).b32(item_id).build()
}

/// A public post reference in one curation.
pub fn curation_post(curation_id: &B32, post_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CURATION_POST).b32(curation_id).b32(post_id).build()
}

/// `WavesImport`, the singleton (1.15): the waves import's cursor.
pub fn waves_import() -> Vec<u8> {
    KeyBuilder::new(family::WAVES_IMPORT).build()
}

/// `PrivateGroup[g]` (P61 "Private groups"): a private wave's MLS group,
/// by its handle.
pub fn private_group(g: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PRIVATE_GROUP).b32(g).build()
}

/// `KeyEpoch[(g, n)]` (P61 "Private groups"): how group g's epoch n was
/// made.
pub fn key_epoch(g: &B32, n: u32) -> Vec<u8> {
    KeyBuilder::new(family::KEY_EPOCH).b32(g).u32(n).build()
}

/// `ProposalEntry[(g, n, i)]` (P61 "Private groups"): epoch n's i-th
/// proposal.
pub fn proposal_entry(g: &B32, n: u32, i: u16) -> Vec<u8> {
    KeyBuilder::new(family::PROPOSAL_ENTRY).b32(g).u32(n).u16(i).build()
}

/// `WaveGroup[waveId]` (P61 "Private groups"): a wave's current group.
pub fn wave_group(wave_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WAVE_GROUP).b32(wave_id).build()
}

/// `GroupMark[(g, principalId)]` (P61 "Private groups"): when an identity
/// last repaired or joined group g.
pub fn group_mark(g: &B32, principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::GROUP_MARK).b32(g).b32(principal).build()
}

/// `RaterCount[matter]` (1.15): the raters of matter 3 and above.
pub fn rater_count(matter: u8) -> Vec<u8> {
    KeyBuilder::new(family::RATER_COUNT).u8(matter).build()
}

/// `Decision[decisionId]` (1.16).
pub fn decision(decision_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::DECISION).b32(decision_id).build()
}

/// `Pause[(decisionId, pauseId)]` (1.16).
pub fn pause(decision_id: &B32, pause_id: u32) -> Vec<u8> {
    KeyBuilder::new(family::PAUSE).b32(decision_id).u32(pause_id).build()
}

/// `Entry[entryId]` (1.16).
pub fn entry(entry_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ENTRY).b32(entry_id).build()
}

/// `EntryHistory[(entryId, seq)]` (1.16).
pub fn entry_history(entry_id: &B32, seq: u32) -> Vec<u8> {
    KeyBuilder::new(family::ENTRY_HISTORY).b32(entry_id).u32(seq).build()
}

/// `AuthorEntries[(decisionId, author)]` (1.16).
pub fn author_entries(decision_id: &B32, author: &B32) -> Vec<u8> {
    KeyBuilder::new(family::AUTHOR_ENTRIES).b32(decision_id).b32(author).build()
}

/// `Vote[(voter, decisionId, entryId)]` (1.16).
pub fn vote(voter: &B32, decision_id: &B32, entry_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::VOTE).b32(voter).b32(decision_id).b32(entry_id).build()
}

/// `VoterBudget[(voter, decisionId)]` (1.16).
pub fn voter_budget(voter: &B32, decision_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::VOTER_BUDGET).b32(voter).b32(decision_id).build()
}

/// `Result[(id, D)]` (1.16): a decision's or a poll's result at time D.
pub fn result(id: &B32, d_ms: u64) -> Vec<u8> {
    KeyBuilder::new(family::RESULT).b32(id).u64(d_ms).build()
}

/// `Poll[pollId]` (1.16).
pub fn poll(poll_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::POLL).b32(poll_id).build()
}

/// `PollBallot[(pollId, cid)]` (1.16): a snapshot cluster's ballot.
pub fn poll_ballot(poll_id: &B32, cid: &B32) -> Vec<u8> {
    KeyBuilder::new(family::POLL_BALLOT).b32(poll_id).b32(cid).build()
}

/// `DecisionPolicy[(decisionId, version)]` (1.16).
pub fn decision_policy(decision_id: &B32, version: u32) -> Vec<u8> {
    KeyBuilder::new(family::DECISION_POLICY).b32(decision_id).u32(version).build()
}

/// `VoteAt[(voter, decisionId, i)]` (1.16): a voter's votes in a decision.
pub fn vote_at(voter: &B32, decision_id: &B32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::VOTE_AT).b32(voter).b32(decision_id).u32(i).build()
}

/// `VoterAt[i]` (1.16): the vote scan's list of VoterBudgets.
pub fn voter_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::VOTER_AT).u32(i).build()
}

/// `DecisionEntryAt[(decisionId, i)]` (1.16): a decision's ACTIVE entries.
pub fn decision_entry_at(decision_id: &B32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::DECISION_ENTRY_AT).b32(decision_id).u32(i).build()
}

/// `VoteReduce`, the singleton (1.16): the vote reduction under way.
pub fn vote_reduce() -> Vec<u8> {
    KeyBuilder::new(family::VOTE_REDUCE).build()
}

/// `VoteScan`, the singleton (1.16): the daily vote scan's cursor.
pub fn vote_scan() -> Vec<u8> {
    KeyBuilder::new(family::VOTE_SCAN).build()
}

/// `PollCount[waveId]` (1.16): a wave's open polls.
pub fn poll_count(wave_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::POLL_COUNT).b32(wave_id).build()
}

/// `PauseAt[(decisionId, i)]` (1.16): a decision's live pauses.
pub fn pause_at(decision_id: &B32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::PAUSE_AT).b32(decision_id).u32(i).build()
}

/// `DecisionExport[(decisionId, v)]` (0x0615, P61 "Decision export", rule
/// version 18): version `v` of a decision's export settings.
pub fn decision_export(decision_id: &B32, v: u32) -> Vec<u8> {
    KeyBuilder::new(family::DECISION_EXPORT).b32(decision_id).u32(v).build()
}

/// `DecisionExportHead[decisionId]` (0x0616, P61 "Decision export"): the
/// decision's last version.
pub fn decision_export_head(decision_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::DECISION_EXPORT_HEAD).b32(decision_id).build()
}

/// `EntryEditedTo[entryId]` (rule version 17, submission edits): the entry
/// SUBMISSION_EDIT made in an EDITED entry's place, written once and kept.
pub fn entry_edited_to(entry_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ENTRY_EDITED_TO).b32(entry_id).build()
}

// --------------------------------------------- the pTDH row (P65 section 3)

/// `PtdhScope[scopeId]` (0x0810): a scope, shared by every grant naming it.
pub fn ptdh_scope(scope_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_SCOPE).b32(scope_id).build()
}

/// `PtdhGrant[grantId]` (0x0811).
pub fn ptdh_grant(grant_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_GRANT).b32(grant_id).build()
}

/// `PtdhGrantAt[(grantor, i)]` (0x0812): a grantor's grants.
pub fn ptdh_grant_at(grantor: &B32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_GRANT_AT).b32(grantor).u32(i).build()
}

/// `PtdhByGrantee[(kind, grantee, grantId)]` (0x0813), presence: a
/// grantee's grants, for the node's reads.
pub fn ptdh_by_grantee(kind: u8, grantee: &B32, grant_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_BY_GRANTEE).u8(kind).b32(grantee).b32(grant_id).build()
}

/// `PtdhOut[(grantor, kind, id)]` (0x0814): a grantor's live and held
/// amounts under a WAVE or DECISION key.
pub fn ptdh_out(grantor: &B32, kind: u8, id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_OUT).b32(grantor).u8(kind).b32(id).build()
}

/// `PtdhIn[(holderKind, holder, kind, id)]` (0x0815): what a holder
/// receives under a WAVE or DECISION key.
pub fn ptdh_in(holder_kind: u8, holder: &B32, kind: u8, id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_IN).u8(holder_kind).b32(holder).u8(kind).b32(id).build()
}

/// `PtdhHolder[(holderKind, holder)]` (0x0816): a holder's summary.
pub fn ptdh_holder(holder_kind: u8, holder: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_HOLDER).u8(holder_kind).b32(holder).build()
}

/// `PtdhNarrowAt[(grantor, i)]` (0x0817): a grantor's WAVE and DECISION
/// keys.
pub fn ptdh_narrow_at(grantor: &B32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_NARROW_AT).b32(grantor).u32(i).build()
}

/// `PtdhList[(list, day, i)]` (0x0818): list 1 LAPSE by endDay, 2 SETTLE by
/// settleDay.
pub fn ptdh_list(list: u8, day: u32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_LIST).u8(list).u32(day).u32(i).build()
}

/// `PtdhListCount[(list, day)]` (0x0819).
pub fn ptdh_list_count(list: u8, day: u32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_LIST_COUNT).u8(list).u32(day).build()
}

/// `PtdhGrantorAt[i]` (0x081A): the grant scan's list of grantors.
pub fn ptdh_grantor_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::PTDH_GRANTOR_AT).u32(i).build()
}

/// `PtdhScan`, the singleton (0x081B): the grant scan's and the settle's
/// cursors.
pub fn ptdh_scan() -> Vec<u8> {
    KeyBuilder::new(family::PTDH_SCAN).build()
}

/// `PtdhReduce`, the singleton (0x081C): the cut of one grantor under way.
pub fn ptdh_reduce() -> Vec<u8> {
    KeyBuilder::new(family::PTDH_REDUCE).build()
}

/// `LentCut`, the singleton (0x081D): P69 5.8's lent-cut queue's ends.
pub fn lent_cut() -> Vec<u8> {
    KeyBuilder::new(family::LENT_CUT).build()
}

/// `LentCutAt[i]` (0x081E): P69 5.8's lent-cut queue's entries.
pub fn lent_cut_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::LENT_CUT_AT).u32(i).build()
}

// ------------------------------------------ the AI row (P61 1.17, 4.3)

/// `Provider[provider]` (0x1202): a provider's record, keyed by its
/// address word.
pub fn provider(provider: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PROVIDER).b32(provider).build()
}

/// `ServingKey[(provider, keyIndex)]` (0x1203): one serving key's life
/// under one index.
pub fn serving_key(provider: &B32, key_index: u16) -> Vec<u8> {
    KeyBuilder::new(family::SERVING_KEY).b32(provider).u16(key_index).build()
}

/// A wallet may post a single batch per completed Champion minute.
pub fn champion_anchor(minute: u32, poster: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ANCHOR).u16(3).u32(minute).b32(poster).u16(u16::MAX).build()
}

/// `ServingKeyOwner[publicKey]` (0x1211): the provider and the newest
/// index of an Ed25519 key's 32 bytes.
pub fn serving_key_owner(public_key: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SERVING_KEY_OWNER).b32(public_key).build()
}

/// `AssetMeta[assetId]` (0x1701, rule version 12): a created asset's
/// creator and metadata.
pub fn asset_meta(asset_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ASSET_META).b32(asset_id).build()
}

/// `Collection[collectionId]` (0x1702, rule version 12): a collection of
/// the 6529 NFT.
pub fn collection(collection_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::COLLECTION).b32(collection_id).build()
}

/// `Work[workId]` (0x1703): a work, DRAFT or OPEN.
pub fn work(work_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WORK).b32(work_id).build()
}

/// `Holding[(workId, classIndex, holder)]` (0x1704): what an address holds
/// of one class, `holder` its address word.
pub fn holding(work_id: &B32, class_index: u8, holder: &B32) -> Vec<u8> {
    KeyBuilder::new(family::HOLDING).b32(work_id).u8(class_index).b32(holder).build()
}

/// `Class[(workId, classIndex)]` (0x1710): one way of owning a work.
pub fn nft_class(work_id: &B32, class_index: u8) -> Vec<u8> {
    KeyBuilder::new(family::NFT_CLASS).b32(work_id).u8(class_index).build()
}

/// `Unit[(workId, classIndex, serial)]` (0x1711): a numbered unit.
pub fn unit(work_id: &B32, class_index: u8, serial: u64) -> Vec<u8> {
    KeyBuilder::new(family::UNIT).b32(work_id).u8(class_index).u64(serial).build()
}

pub fn blob(root: &B32) -> Vec<u8> {
    KeyBuilder::new(family::BLOB).b32(root).build()
}

pub fn blob_chunk(root: &B32, index: u16) -> Vec<u8> {
    KeyBuilder::new(family::BLOB_CHUNK).b32(root).u16(index).build()
}

pub fn blob_at(currency: &B32, n: u64) -> Vec<u8> {
    KeyBuilder::new(family::BLOB_AT).b32(currency).u64(n).build()
}

pub fn nft_count(kind: u8, scope: &B32, index: u8) -> Vec<u8> {
    KeyBuilder::new(family::COUNT).u8(kind).b32(scope).u8(index).build()
}

pub fn nft_script_set(p0: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SCRIPT_SET).b32(p0).build()
}

pub fn nft_machine(p0: &B32) -> Vec<u8> {
    KeyBuilder::new(family::MACHINE).b32(p0).build()
}

pub fn nft_cons_event(p0: &B32, p1: u32) -> Vec<u8> {
    KeyBuilder::new(family::CONS_EVENT).b32(p0).u32(p1).build()
}

pub fn nft_attestation(p0: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ATTESTATION).b32(p0).build()
}

pub fn nft_attest_list(p0: u8, p1: &B32, p2: u8) -> Vec<u8> {
    KeyBuilder::new(family::ATTEST_LIST).u8(p0).b32(p1).u8(p2).build()
}

pub fn nft_attest_by(p0: &B32, p1: &B32, p2: u16) -> Vec<u8> {
    KeyBuilder::new(family::ATTEST_BY).b32(p0).b32(p1).u16(p2).build()
}

pub fn nft_catalogue(p0: &B32, p1: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CATALOGUE).b32(p0).b32(p1).build()
}

pub fn nft_catalogue_at(p0: &B32, p1: u32) -> Vec<u8> {
    KeyBuilder::new(family::CATALOGUE_AT).b32(p0).u32(p1).build()
}

pub fn unit_hold(hold_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::UNIT_HOLD).b32(hold_id).build()
}

/// The loan clock also records the prior owner for round one.
pub fn loan_clock(hold_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::LOAN_CLOCK).b32(hold_id).build()
}

pub fn pending_transfer_quantity(work_id: &B32, class_index: u8, principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PENDING_TRANSFER_QUANTITY).b32(work_id).u8(class_index).b32(principal).build()
}

/// A later round keeps the owner entitled to that round's payments.
pub fn loan_prior_owner(hold_id: &B32, round: u32) -> Vec<u8> {
    KeyBuilder::new(family::LOAN_PRIOR_OWNER).b32(hold_id).u32(round).build()
}

pub fn class_terms(work: &B32, index: u8) -> Vec<u8> {
    KeyBuilder::new(family::CLASS_TERMS).b32(work).u8(index).build()
}
pub fn compose(work: &B32) -> Vec<u8> {
    KeyBuilder::new(family::COMPOSE).b32(work).build()
}
pub fn recipe(work: &B32, index: u8) -> Vec<u8> {
    KeyBuilder::new(family::RECIPE).b32(work).u8(index).build()
}
pub fn citations(work: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CITATIONS).b32(work).build()
}
pub fn wallet_pool_collection(collection: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WALLET_POOL_COLLECTION).b32(collection).build()
}
pub fn wallet_holding_book(work: &B32, index: u8, holder: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WALLET_HOLDING_BOOK).b32(work).u8(index).b32(holder).build()
}

pub fn class_world(work_id: &B32, class_index: u8) -> Vec<u8> {
    KeyBuilder::new(family::CLASS_WORLD).b32(work_id).u8(class_index).build()
}

pub fn custody(work_id: &B32, class_index: u8, serial: u64) -> Vec<u8> {
    KeyBuilder::new(family::CUSTODY).b32(work_id).u8(class_index).u64(serial).build()
}

pub fn attestor_set(set_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ATTESTOR_SET).b32(set_id).build()
}

pub fn unit_rights(work_id: &B32, class_index: u8, serial: u64) -> Vec<u8> {
    KeyBuilder::new(family::UNIT_RIGHTS).b32(work_id).u8(class_index).u64(serial).build()
}

/// `Covenant[workId]` (0x1712): a work's delay and powers.
pub fn covenant(work_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::COVENANT).b32(work_id).build()
}

/// `Receipt[receiptId]` (0x1713): units that wait for an address that
/// never signed to take them.
pub fn receipt(receipt_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::RECEIPT).b32(receipt_id).build()
}

/// `ReceiptCount[(side, party)]` (0x1714): side 1 SENDER, 2 RECIPIENT; the
/// party an address word.
pub fn receipt_count(side: u8, party: &B32) -> Vec<u8> {
    KeyBuilder::new(family::RECEIPT_COUNT).u8(side).b32(party).build()
}

/// `Split[(workId, kind)]` (0x1715): kind 1 PRIMARY, 2 RESALE.
pub fn split(work_id: &B32, kind: u8) -> Vec<u8> {
    KeyBuilder::new(family::SPLIT).b32(work_id).u8(kind).build()
}

/// `Owned[(scope, scopeId, holder)]` (0x1716): what an address holds of a
/// work (scope 1) or a collection (scope 2), over its classes or works.
pub fn owned(scope: u8, scope_id: &B32, holder: &B32) -> Vec<u8> {
    KeyBuilder::new(family::OWNED).u8(scope).b32(scope_id).b32(holder).build()
}

/// `OriginalSeal[(creator, contentRoot)]` (0x1717): the work a creator's
/// ORIGINAL of this content was first minted in.
pub fn original_seal(creator: &B32, content_root: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ORIGINAL_SEAL).b32(creator).b32(content_root).build()
}

/// `Order[orderId]` (0x1705, rule version 14): a stored order.
pub fn order(order_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ORDER).b32(order_id).build()
}

/// `MakerOrders[maker]` (0x1706): a maker's open orders and its counter,
/// the maker an address word.
pub fn maker_orders(maker: &B32) -> Vec<u8> {
    KeyBuilder::new(family::MAKER_ORDERS).b32(maker).build()
}

pub fn sale(x0: &B32, x1: u8) -> Vec<u8> {
    KeyBuilder::new(family::SALE).b32(x0).u8(x1).build()
}
pub fn open_sales(x0: &B32) -> Vec<u8> {
    KeyBuilder::new(family::OPEN_SALES).b32(x0).build()
}

/// `Fill[(itemId, buyer)]` (rule version 14): a fill held for its block's
/// clearing step, the buyer an address word.
pub fn fill(item_id: &B32, buyer: &B32) -> Vec<u8> {
    KeyBuilder::new(family::FILL).b32(item_id).b32(buyer).build()
}

/// `FillList` (rule version 14): how many fills the block holds.
pub fn fill_list() -> Vec<u8> {
    KeyBuilder::new(family::FILL_LIST).build()
}

/// `FillListAt[i]` (rule version 14): the block's i-th held fill.
pub fn fill_list_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::FILL_LIST_AT).u32(i).build()
}

/// `Standing[(workId, power, creator)]` (0x171A, rule version 18): one
/// creator's standing renounce of a power, `creator` the i of
/// `creators[i]`.
pub fn standing(work_id: &B32, power: u8, creator: u8) -> Vec<u8> {
    KeyBuilder::new(family::STANDING).b32(work_id).u8(power).u8(creator).build()
}

/// `ContentVersion[(workId, version)]` (0x1736, rule version 18): a
/// PROPOSE work's offered version, 2 and up.
pub fn content_version(work_id: &B32, version: u32) -> Vec<u8> {
    KeyBuilder::new(family::CONTENT_VERSION).b32(work_id).u32(version).build()
}

/// `HoldingVersion[(workId, classIndex, holder)]` (0x1737, rule version
/// 18): the version a holder's pooled units of a class show, 1 when
/// absent; `holder` its address word.
pub fn holding_version(work_id: &B32, class_index: u8, holder: &B32) -> Vec<u8> {
    KeyBuilder::new(family::HOLDING_VERSION).b32(work_id).u8(class_index).b32(holder).build()
}

/// `Care[workId]` (0x1739, rule version 18): a work's care record, which
/// counts a PROPOSE work's offers.
pub fn care(work_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CARE).b32(work_id).build()
}

/// `Pool[poolId]` (0x1801, rule version 19).
pub fn pool(pool_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::POOL).b32(pool_id).build()
}

/// `PoolPair[assetA, assetB, feeBps]` (0x1802): the pool of a pair at a
/// fee.
pub fn pool_pair(asset_a: &B32, asset_b: &B32, fee_bps: u16) -> Vec<u8> {
    KeyBuilder::new(family::POOL_PAIR).b32(asset_a).b32(asset_b).u16(fee_bps).build()
}

/// `Swap[poolId, trader]` (0x1803): a wallet's last swap in a pool, the
/// trader its address word.
pub fn swap(pool_id: &B32, trader: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SWAP).b32(pool_id).b32(trader).build()
}

/// `SwapList`, the singleton (0x1804): the block's held swaps' height and
/// count.
pub fn swap_list() -> Vec<u8> {
    KeyBuilder::new(family::SWAP_LIST).build()
}

/// `SwapListAt[index]` (0x1805): one held swap of the block, by position.
pub fn swap_list_at(index: u32) -> Vec<u8> {
    KeyBuilder::new(family::SWAP_LIST_AT).u32(index).build()
}

// ----------------------------------- the model list (6529 AI's part A)

/// `ModelEntry[modelId]` (0x1201): a model list entry, keyed by its ID,
/// `DerivedId` of its MODEL_REGISTER body.
pub fn model_entry(model_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::MODEL_ENTRY).b32(model_id).build()
}

// ----------------------------- 6529 AI's paid channels (rule version 15)

/// `Channel[channelId]` (0x1204): a paid channel, keyed by
/// `ObjectId(txId, 0, 0x1204)` of its CHANNEL_OPEN.
pub fn channel(channel_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CHANNEL).b32(channel_id).build()
}

/// Outstanding amount in one test channel.
pub fn channel_commitment(asset: &B32, id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CHANNEL_COMMITMENT).b32(asset).b32(id).build()
}

/// One address word across its channels. Never an identity ID.
pub fn wallet_commitment(asset: &B32, payer: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WALLET_COMMITMENT).b32(asset).b32(payer).build()
}

/// Progress of the single test-currency conversion.
pub fn payer_conversion() -> Vec<u8> {
    KeyBuilder::new(family::PAYER_CONVERSION).build()
}

/// Provider collateral for one asset.
pub fn provider_bond(asset: &B32, provider: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PROVIDER_BOND).b32(asset).b32(provider).build()
}

/// Authorized serving keys for a channel.
pub fn channel_pay_keys(asset: &B32, channel: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CHANNEL_PAY_KEYS).b32(asset).b32(channel).build()
}

/// Cumulative halted time and its most recent gaps.
pub fn halt_clock() -> Vec<u8> {
    KeyBuilder::new(family::HALT_CLOCK).build()
}

/// The first pending payment retirement.
pub fn payment_retire_head() -> Vec<u8> {
    KeyBuilder::new(family::PAYMENT_RETIRE_HEAD).build()
}

/// Successor of an indexed payment retirement.
pub fn payment_retire_link(kind: u16, id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PAYMENT_RETIRE_LINK).u16(kind).b32(id).build()
}

/// Held payment deposit for one asset.
pub fn redeemed_ticket(asset: &B32, digest: &B32) -> Vec<u8> {
    KeyBuilder::new(family::REDEEMED_TICKET).b32(asset).b32(digest).build()
}
pub fn deposit_escrow(asset: &B32, deposit: &B32) -> Vec<u8> {
    KeyBuilder::new(family::DEPOSIT_ESCROW).b32(asset).b32(deposit).build()
}

/// `Balance[CHANNEL, channelId, assetId]`: a channel's money, holder kind
/// 7, always the channel's `deposited - paid`.
pub fn channel_balance(channel_id: &B32, asset: &B32) -> Vec<u8> {
    balance(HolderKind::Channel, channel_id, asset)
}

// ------------------------- founder-run champions (rule version 17)

/// `Champion[champion]` (0x1401): a champion, keyed by its principal id.
pub fn champion(champion: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CHAMPION).b32(champion).build()
}

/// `ChampionStore[(champion, store)]` (0x1423): one of a champion's
/// knowledge stores, 0 to 3.
pub fn champion_store(champion: &B32, store: u8) -> Vec<u8> {
    KeyBuilder::new(family::CHAMPION_STORE).b32(champion).u8(store).build()
}

/// `ChampionAt[i]` (0x1425): the i-th champion marked, from 0.
pub fn champion_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::CHAMPION_AT).u32(i).build()
}

/// `ChampionScan` (0x1426): the champions' count and the daily champion
/// scan's day and cursor.
pub fn champion_scan() -> Vec<u8> {
    KeyBuilder::new(family::CHAMPION_SCAN).build()
}

/// `ChampionRelease[champion]` (0x1427, rule version 18): the slot and
/// time of the block that released the champion.
pub fn champion_release(champion: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CHAMPION_RELEASE).b32(champion).build()
}

/// `ChampionTermKey[(champion, term)]` (0x1428, rule version 18): the
/// term's key, its grant and the time it was stored.
pub fn champion_term_key(champion: &B32, term: u32) -> Vec<u8> {
    KeyBuilder::new(family::CHAMPION_TERM_KEY).b32(champion).u32(term).build()
}

/// `ChampionListLast[champion]` (0x1429, rule version 18): the last
/// window and day a champion's lists were sent in, and which senders sent.
pub fn champion_list_last(champion: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CHAMPION_LIST_LAST).b32(champion).build()
}

/// `FeeSpend[account]`: what an account with a policy was charged on one
/// day for transactions whose signers do not meet MONEY (CHAIN-SPEC 1.9).
pub fn fee_spend(account: &B32) -> Vec<u8> {
    KeyBuilder::new(family::FEE_SPEND).b32(account).build()
}

/// EverydaySpend's family (rule version 9, proposed, DESIGN B4; spec lane
/// A's 0x0131): an address account's EVERYDAY bucket. Outside `mod family`,
/// which scripts/check_registry.py holds to the pinned spec, until the
/// train's spec commit assigns it.
pub const EVERYDAY_SPEND_FAMILY: u16 = 0x0131;

/// `EverydaySpend[account]` (rule version 9, proposed): an address
/// account's EVERYDAY bucket, keyed by its address word.
pub fn everyday_spend(account: &B32) -> Vec<u8> {
    KeyBuilder::new(EVERYDAY_SPEND_FAMILY).b32(account).build()
}

/// CoSpend's family (P61 "Co-signing through a wallet's own rules: rule
/// version 17", proposed 0x0139): what a member wallet's phone alone has
/// approved of its shared accounts' and identities' money. Outside `mod
/// family`, which scripts/check_registry.py holds to the pinned spec,
/// until the spec commit that composes rule version 17 assigns it.
pub const CO_SPEND_FAMILY: u16 = 0x0139;

/// `CoSpend[account]` (rule version 17): a member wallet's
/// bucket of others' money approved through its EVERYDAY rule, keyed by
/// its address word.
pub fn co_spend(account: &B32) -> Vec<u8> {
    KeyBuilder::new(CO_SPEND_FAMILY).b32(account).build()
}

/// EthApprovalProven's family (rule version 18, proposed, in the pinned
/// registry's range reserved for Ethereum approvals): a contract wallet's
/// approval proven from the word the approvals contract stored. Outside
/// `mod family`, which scripts/check_registry.py holds to the pinned spec,
/// until the spec commit that composes rule version 18 assigns it.
pub const ETH_APPROVAL_PROVEN_FAMILY: u16 = 0x0129;

/// `EthApprovalProven[(wallet, changeId)]` (rule version 18, proposed):
/// the wallet's 20 bytes, then the approval's changeId. 54 bytes.
pub fn eth_approval_proven(wallet: &[u8; 20], change_id: &B32) -> Vec<u8> {
    KeyBuilder::new(ETH_APPROVAL_PROVEN_FAMILY).bytes_n(wallet).b32(change_id).build()
}

/// WalletDelegate's family (rule version 19, proposed, P61 "A contract
/// wallet's delegate: rule version 19", in the pinned registry's identity
/// groups range 0x012A-0x012F, reserved for delegation managers and
/// Ethereum approvals): a contract wallet's delegate, the key address that
/// signs for it. Outside `mod
/// family`, which scripts/check_registry.py holds to the pinned spec, until
/// the spec commit that composes rule version 19 assigns it.
pub const WALLET_DELEGATE_FAMILY: u16 = 0x012A;

/// `WalletDelegate[wallet]` (rule version 19, proposed): the contract
/// wallet's 20 bytes. 22 bytes. Keyed by the wallet alone, by no identity,
/// so a join, an exit, a removal and a merge leave it as it is.
pub fn wallet_delegate(wallet: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(WALLET_DELEGATE_FAMILY).bytes_n(wallet).build()
}

/// HandleFixImport's family (rule version 13, P61 "Handle corrections:
/// rule version 13", proposed, in the pinned spec's
/// reserved range 0x0134-0x013F). Outside `mod family`, which
/// scripts/check_registry.py holds to the pinned spec, until a spec pin
/// assigns it.
pub const HANDLE_FIX_IMPORT_FAMILY: u16 = 0x013C;

/// `HandleFixImport`, the singleton (rule version 13): the handle
/// corrections' run, (fileHash, count, next, startMs, doneHeight), as
/// IdentityImport holds the identity import's. Never deleted.
pub fn handle_fix_import() -> Vec<u8> {
    KeyBuilder::new(HANDLE_FIX_IMPORT_FAMILY).build()
}

/// Delayed large payments' families (P61, rule version 17):
/// HeldPayments, a wallet's holds and their stamp; MoneySpend, its window
/// and its safety-tip bucket; and PendingStarters, its pending recovery's
/// starters. Outside `mod family`, which scripts/check_registry.py holds to
/// the pinned spec, until the spec commit that composes rule version 17
/// assigns them.
pub const HELD_PAYMENTS_FAMILY: u16 = 0x0135;
pub const MONEY_SPEND_FAMILY: u16 = 0x0136;
pub const PENDING_STARTERS_FAMILY: u16 = 0x0137;

/// `HeldPayments[account]` (rule version 17): a wallet's holds,
/// keyed by its address word.
pub fn held_payments(account: &B32) -> Vec<u8> {
    KeyBuilder::new(HELD_PAYMENTS_FAMILY).b32(account).build()
}

/// `MoneySpend[account]` (rule version 17): a wallet's window and
/// safety-tip bucket, keyed by its address word.
pub fn money_spend(account: &B32) -> Vec<u8> {
    KeyBuilder::new(MONEY_SPEND_FAMILY).b32(account).build()
}

/// `PendingStarters[account]` (rule version 17): who started a
/// wallet's pending recovery, keyed by its address word.
pub fn pending_starters(account: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING_STARTERS_FAMILY).b32(account).build()
}

/// PendingTerms' family (rule version 19, proposed, P61 "A contract
/// wallet's delegate: rule version 19", "A policy's waiting change"): the
/// terms of an account's waiting policy change that an approval or a
/// delegate signed. 0x0138, the one number the pinned registry's row
/// 0x0134-0x013F held between rule version 17's families. Outside `mod
/// family`, which scripts/check_registry.py holds to the pinned spec,
/// until the spec commit that composes rule version 19 assigns it.
pub const PENDING_TERMS_FAMILY: u16 = 0x0138;

/// `PendingTerms[account]` (rule version 19, proposed): keyed by the
/// account as its AccountPolicy record is, an identity, a shared account
/// or a key wallet's address word. 34 bytes.
pub fn pending_terms(account: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING_TERMS_FAMILY).b32(account).build()
}

/// `HandleClaimAt[principalId]` (P61, rule version 8): when the identity
/// last claimed a handle.
pub fn handle_claim_at(principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::HANDLE_CLAIM_AT).b32(principal).build()
}

/// `HandleTakeBack[principalId]` (P61's identity extras, E15): the one
/// name the identity may take back, the latest it gave up.
pub fn handle_take_back(principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::HANDLE_TAKE_BACK).b32(principal).build()
}

/// `BindingScan`, the singleton.
pub fn binding_scan() -> Vec<u8> {
    KeyBuilder::new(family::BINDING_SCAN).build()
}

pub fn session_key(principal: &B32, key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SESSION_KEY).b32(principal).b32(key_id).build()
}

/// `MlsDevice[(principalId, keyId)]` (P61 "Messaging devices and
/// records"): the messaging device of p's session key `keyId`.
pub fn mls_device(principal: &B32, key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::MLS_DEVICE).b32(principal).b32(key_id).build()
}

/// `Nonce[principal, keyId, lane]`.
pub fn nonce(principal: &B32, key_id: &B32, lane: u32) -> Vec<u8> {
    KeyBuilder::new(family::NONCE).b32(principal).b32(key_id).u32(lane).build()
}

pub fn capability(grant_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CAPABILITY).b32(grant_id).build()
}

/// `AuthGrantSeen[grantId]`: a grant the one authorization has created.
pub fn auth_grant_seen(grant_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::AUTH_GRANT_SEEN).b32(grant_id).build()
}

/// `Rating[rater, matter, targetKind, target, category]`.
pub fn rating(rater: &B32, matter: u8, target_kind: u8, target: &B32, category: &B32) -> Vec<u8> {
    KeyBuilder::new(family::RATING).b32(rater).u8(matter).u8(target_kind).b32(target).b32(category).build()
}

/// `RatingByTarget[targetKind, target, matter, category, rater]`.
pub fn rating_by_target(target_kind: u8, target: &B32, matter: u8, category: &B32, rater: &B32) -> Vec<u8> {
    KeyBuilder::new(family::RATING_BY_TARGET).u8(target_kind).b32(target).u8(matter).b32(category).b32(rater).build()
}

/// `RaterBudget[rater, matter]`.
pub fn rater_budget(rater: &B32, matter: u8) -> Vec<u8> {
    KeyBuilder::new(family::RATER_BUDGET).b32(rater).u8(matter).build()
}

/// `RatingTotal[targetKind, target, matter, category]`.
pub fn rating_total(target_kind: u8, target: &B32, matter: u8, category: &B32) -> Vec<u8> {
    KeyBuilder::new(family::RATING_TOTAL).u8(target_kind).b32(target).u8(matter).b32(category).build()
}

pub fn category(id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::CATEGORY).b32(id).build()
}

/// `RatingAt[rater, matter, i]`: a rater's i-th rating of a matter.
pub fn rating_at(rater: &B32, matter: u8, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::RATING_AT).b32(rater).u8(matter).u32(i).build()
}

/// `RaterAt[matter, i]`: a matter's i-th rater.
pub fn rater_at(matter: u8, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::RATER_AT).u8(matter).u32(i).build()
}

/// `RatingScan`, the singleton.
pub fn rating_scan() -> Vec<u8> {
    KeyBuilder::new(family::RATING_SCAN).build()
}

/// `RatingReduce`, the singleton.
pub fn rating_reduce() -> Vec<u8> {
    KeyBuilder::new(family::RATING_REDUCE).build()
}

/// `Balance[holderKind, holder, assetId]`.
pub fn balance(kind: HolderKind, holder: &B32, asset: &B32) -> Vec<u8> {
    KeyBuilder::new(family::BALANCE).u8(kind as u8).b32(holder).b32(asset).build()
}

pub fn asset(asset_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ASSET).b32(asset_id).build()
}

pub fn spend_allowance(owner: &B32, spender: &B32, asset_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SPEND_ALLOWANCE).b32(owner).b32(spender).b32(asset_id).build()
}

/// `Receivable[address]`: an address that has shown it can sign.
pub fn receivable(address: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::RECEIVABLE).bytes_n(address).build()
}

/// `Pending[pendingId]`: a credit held until its address claims it.
pub fn pending(pending_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PENDING).b32(pending_id).build()
}

/// `PendingCount[side, party]`: side 1 a sender principal, 2 a recipient
/// address word.
pub fn pending_count(side: u8, party: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PENDING_COUNT).u8(side).b32(party).build()
}

/// `Escrow[escrowId]` (P61 "Escrow: rule version 11"): an escrow's terms
/// and state; its money is `Balance[(5, escrowId, assetId)]`.
pub fn escrow(escrow_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ESCROW).b32(escrow_id).build()
}

/// `PayoutRoute[principalId, validatorKeyId]`; key zero is the default
/// route.
pub fn payout_route(principal: &B32, validator_key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PAYOUT_ROUTE).b32(principal).b32(validator_key_id).build()
}

/// `SponsorAllowance[allowanceId]` (P61 "Fee sponsors: rule version 11"):
/// a fee allowance's terms; its held balance is `Balance[(5, allowanceId,
/// assetId)]`.
pub fn sponsor_allowance(allowance_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SPONSOR_ALLOWANCE).b32(allowance_id).build()
}

/// `SponsorUse[(allowanceId, slot)]`: what the beneficiary at `slot` of the
/// allowance's list has used of it, over its life and in a cycle day.
pub fn sponsor_use(allowance_id: &B32, slot: u8) -> Vec<u8> {
    KeyBuilder::new(family::SPONSOR_USE).b32(allowance_id).u8(slot).build()
}

/// `SettleCursor`, the singleton of the daily settle (CHAIN-SPEC 7.5).
pub fn settle_cursor() -> Vec<u8> {
    KeyBuilder::new(family::SETTLE_CURSOR).build()
}

/// `AwardDay[day]`: a day's vote total and its count of keys (7.2).
pub fn award_day(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::AWARD_DAY).u32(day).build()
}

/// `KeyDay[(day, keyId)]`: a validator key's weights for a day (7.2).
pub fn key_day(day: u32, key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::KEY_DAY).u32(day).b32(key_id).build()
}

/// `KeyDayAt[(day, i)]`: the day's keys by index, `i` below
/// `AwardDay.keys`.
pub fn key_day_at(day: u32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::KEY_DAY_AT).u32(day).u32(i).build()
}

/// `SettleAccount[account]`: a validator account's place in the settle's
/// list and its count of buckets (7.3).
pub fn settle_account(account: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SETTLE_ACCOUNT).b32(account).build()
}

/// `SettleAccountAt[i]`: the settle's list by index, `i` below
/// `SettleCursor.accounts`.
pub fn settle_account_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::SETTLE_ACCOUNT_AT).u32(i).build()
}

/// `Bucket[(account, keyId)]`: a bucket's place in its account's list, the
/// latest day its key earned weight, and its daily record (7.3, 7.6).
/// keyId zero is the account's own bucket.
pub fn bucket(account: &B32, key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::BUCKET).b32(account).b32(key_id).build()
}

/// `BucketAt[(account, i)]`: an account's buckets by index, `i` below
/// `SettleAccount.buckets`.
pub fn bucket_at(account: &B32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::BUCKET_AT).b32(account).u32(i).build()
}

/// `Incident[account]`: the account's incident state (7.2, 8.5), one
/// record however long its period: the awards period `fromDay` to `toDay`
/// at `step`, the day the roster fix leaves it off until, and the ladder's
/// two latest incident days. Never deleted; none reads as all zero.
pub fn incident(account: &B32) -> Vec<u8> {
    KeyBuilder::new(family::INCIDENT).b32(account).build()
}

/// `AwardDelivery[account]`: how the account receives its awards, AUTO or
/// CLAIM (CHAIN-SPEC 1.13). No record reads as AUTO. What it has to claim
/// is `Balance[CLAIMABLE, account, currencyAsset]`.
pub fn award_delivery(account: &B32) -> Vec<u8> {
    KeyBuilder::new(family::AWARD_DELIVERY).b32(account).build()
}

/// `SettleRange`, the singleton (7.5, move 4): the last day of a walk of
/// more than one day; absent for a walk of one day and between walks.
pub fn settle_range() -> Vec<u8> {
    KeyBuilder::new(family::SETTLE_RANGE).build()
}

/// `DaySplits[day]` (7.5, move 4): a later day of the walk under way, its
/// four splits and its count of keys, fixed at the walk's start. The
/// walk's first day's splits are SettleCursor's.
pub fn day_splits(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::DAY_SPLITS).u32(day).build()
}

/// `OffRosterAt[i]` (7.5, move 4): the off-roster list's account at place
/// `i`, an account whose settle list held only its own bucket.
pub fn off_roster_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::OFF_ROSTER_AT).u32(i).build()
}

/// `OffRosterAccount[account]` (7.5, move 4): the account's place on the
/// off-roster list plus 1, so no record is all zero (4.1).
pub fn off_roster_account(account: &B32) -> Vec<u8> {
    KeyBuilder::new(family::OFF_ROSTER_ACCOUNT).b32(account).build()
}

/// `OffRosterWalk`, the singleton (7.5, move 4): the off-roster list's
/// length, the next account its best-effort walk takes, and how many the
/// walk under way still takes.
pub fn off_roster_walk() -> Vec<u8> {
    KeyBuilder::new(family::OFF_ROSTER_WALK).build()
}

/// `VestEntries[(account, keyId)]` (7.4 under vestRule 2, rule version 3,
/// D181): the bucket's unvested amounts as linear entries, one a day it
/// took something, ascending by day, at most `records::MAX_VEST_ENTRIES`.
/// keyId zero is the account's own bucket, as `Bucket`'s.
pub fn vest_entries(account: &B32, key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::VEST_ENTRIES).b32(account).b32(key_id).build()
}

/// `ForfeitEntries`, the singleton (7.4 under vestRule 2, rule version 3,
/// D181): FORFEIT_POOL's amounts as linear entries, which return to the
/// award budget as they release.
pub fn forfeit_entries() -> Vec<u8> {
    KeyBuilder::new(family::FORFEIT_ENTRIES).build()
}

/// `AttestDay[day]` (rule version 5, OWNER-4): how many keys attested a
/// root of TDH day `day`, the length of its KeyAttestAt list.
pub fn attest_day(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::ATTEST_DAY).u32(day).build()
}

/// `KeyAttestAt[(day, i)]` (rule version 5): the i-th key that attested a
/// root of TDH day `day`, `i` below `AttestDay.keys`.
pub fn key_attest_at(day: u32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::KEY_ATTEST_AT).u32(day).u32(i).build()
}

/// `KeyAttest[(day, keyId)]` (rule version 5), a presence record: the key
/// attested a root of TDH day `day`, so its award weights for that day
/// count.
pub fn key_attest(day: u32, key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::KEY_ATTEST).u32(day).b32(key_id).build()
}

/// `MarkClean`, the singleton (rule version 13, P61 7.5): the next award
/// day whose marks the marks' clean-up deletes, and how many of that day's
/// marks it has deleted. The first walk that starts under rule version 13
/// writes it.
pub fn mark_clean() -> Vec<u8> {
    KeyBuilder::new(family::MARK_CLEAN).build()
}

/// `CurrencySwitch`: the deletion's cursor while the switch's deletion
/// runs (CHAIN-SPEC 3.6), absent before and after it.
pub fn currency_switch() -> Vec<u8> {
    KeyBuilder::new(family::CURRENCY_SWITCH).build()
}

/// `SwitchJobs`, the singleton (rule version 18, P61 1.31): the switch's
/// `jobsTo`, phase 7's bound, from the switch step, where the outbox
/// exists, until phase 7 ends (CHAIN-SPEC 3.6).
pub fn switch_jobs() -> Vec<u8> {
    KeyBuilder::new(family::SWITCH_JOBS).build()
}

/// `FeeMarket[resourceId]`: the resource's base fee for the next block.
/// The id is a uint8, ids 1 to 239 (CHAIN-SPEC 3.2, 4.3).
pub fn fee_market(resource_id: u8) -> Vec<u8> {
    KeyBuilder::new(family::FEE_MARKET).u8(resource_id).build()
}

/// `FeeShare[slot]`.
pub fn fee_share(slot: u64) -> Vec<u8> {
    KeyBuilder::new(family::FEE_SHARE).u64(slot).build()
}

/// `FeeShares`, the singleton over the live FeeShares.
pub fn fee_shares() -> Vec<u8> {
    KeyBuilder::new(family::FEE_SHARES).build()
}

/// `TdhDay[cycleDay]`: an applied TDH day's roots and totals.
pub fn tdh_day(cycle_day: u32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_DAY).u32(cycle_day).build()
}

/// `TdhTally[day, round, dayRoot]` (rule version 5): the active weight that
/// attested `dayRoot` for TDH day `day` in round `round`, by source class.
pub fn tdh_tally(day: u32, round: u32, day_root: &B32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_TALLY).u32(day).u32(round).b32(day_root).build()
}

/// `TdhHistTally[day, round, agreeRoot]` (rule version 5): the same weight
/// by the full agreed pair, the day root with its history root and count.
pub fn tdh_hist_tally(day: u32, round: u32, agree_root: &B32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_HIST_TALLY).u32(day).u32(round).b32(agree_root).build()
}

/// `TdhKeyRoot[day, round, keyId]` (rule version 5): the root a key
/// attested for (day, round), or ABSTAIN.
pub fn tdh_key_root(day: u32, round: u32, key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_KEY_ROOT).u32(day).u32(round).b32(key_id).build()
}

/// `TdhPassed[day, round]` (rule version 5): the root past the bar in that
/// round.
pub fn tdh_passed(day: u32, round: u32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_PASSED).u32(day).u32(round).build()
}

/// `TdhHistory[day]` (rule version 5): the agreed Ethereum history root and
/// count of an applied day, written and deleted with `TdhDay[day]`.
pub fn tdh_history(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_HISTORY).u32(day).build()
}

/// `TdhRound[day, round]` (rule version 5): how many keys have a record of
/// (day, round), the length of its `TdhKeyAt` list.
pub fn tdh_round(day: u32, round: u32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_ROUND).u32(day).u32(round).build()
}

/// `TdhKeyAt[day, round, i]` (rule version 5): the i-th key recorded for
/// (day, round), the clean-up's index.
pub fn tdh_key_at(day: u32, round: u32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::TDH_KEY_AT).u32(day).u32(round).u32(i).build()
}

/// `TdhClean`, the singleton (rule version 5): the (day, round) pairs that
/// hold records, which the clean-up deletes once they are dead.
pub fn tdh_clean() -> Vec<u8> {
    KeyBuilder::new(family::TDH_CLEAN).build()
}

/// The input-chain index of rule version 13's Ethereum records (P31's
/// leading `uint8 0`): a network reads one Ethereum chain.
pub const ETH_CHAIN: u8 = 0;

/// `EthHeader[(0, number)]` (rule version 13): a committed head (source 1)
/// or a header 0x0D01 recorded (source 2). 11 bytes.
pub fn eth_header(number: u64) -> Vec<u8> {
    KeyBuilder::new(family::ETH_HEADER).u8(ETH_CHAIN).u64(number).build()
}

/// `EthInput[0]` (rule version 13): the committed head, its sequence, the
/// events total and the oldest committed head.
pub fn eth_input() -> Vec<u8> {
    KeyBuilder::new(family::ETH_INPUT).u8(ETH_CHAIN).build()
}

/// `EthStep[stepKey]` (rule version 13): the node a trie path reaches
/// after its first `depth` nibbles, by `chain_tx::eth_proof::step_key`.
/// 34 bytes.
pub fn eth_step(step_key: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ETH_STEP).b32(step_key).build()
}

/// `EthAccount[(number, account)]` (rule version 13). 30 bytes.
pub fn eth_account(number: u64, account: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::ETH_ACCOUNT).u64(number).bytes_n(account).build()
}

/// `EthSlot[(number, account, slot)]` (rule version 13). 62 bytes.
pub fn eth_slot(number: u64, account: &[u8; 20], slot: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ETH_SLOT).u64(number).bytes_n(account).b32(slot).build()
}

/// `EthLog[(number, txIndex, logPos)]` (rule version 13). 14 bytes.
pub fn eth_log(number: u64, tx_index: u16, log_pos: u16) -> Vec<u8> {
    KeyBuilder::new(family::ETH_LOG).u64(number).u16(tx_index).u16(log_pos).build()
}

/// `EthLeaf[(prover, number, txIndex, logPos)]` (rule version 13): a
/// receipt's leaf hashed across parts. 34 bytes.
pub fn eth_leaf(prover: &[u8; 20], number: u64, tx_index: u16, log_pos: u16) -> Vec<u8> {
    KeyBuilder::new(family::ETH_LEAF).bytes_n(prover).u64(number).u16(tx_index).u16(log_pos).build()
}

/// `EthTally[(number, round, attestRoot)]` (rule version 13): the weight
/// a root of a head has in a round.
pub fn eth_tally(number: u64, round: u32, attest_root: &B32) -> Vec<u8> {
    KeyBuilder::new(family::ETH_TALLY).u64(number).u32(round).b32(attest_root).build()
}

/// `EthRound[(number, round)]` (rule version 13): the pair's roots and
/// the keys that signed in it, a bitlist over Roster(round).
pub fn eth_round(number: u64, round: u32) -> Vec<u8> {
    KeyBuilder::new(family::ETH_ROUND).u64(number).u32(round).build()
}

/// `EthRootAt[(number, round, i)]` (rule version 13): the pair's i-th root,
/// the clean-up's index.
pub fn eth_root_at(number: u64, round: u32, i: u32) -> Vec<u8> {
    KeyBuilder::new(family::ETH_ROOT_AT).u64(number).u32(round).u32(i).build()
}

/// `EthClean`, the singleton (rule version 13): the (number, round) pairs
/// that hold records, which the clean-up deletes once they are dead.
pub fn eth_clean() -> Vec<u8> {
    KeyBuilder::new(family::ETH_CLEAN).build()
}

/// `EthLine[line]` (rule version 18): a listed contract's line, 1 to 32.
pub fn eth_line(line: u16) -> Vec<u8> {
    KeyBuilder::new(family::ETH_LINE).u16(line).build()
}

/// `EthLineOf[account]` (rule version 18): the line an address has.
pub fn eth_line_of(account: &[u8; 20]) -> Vec<u8> {
    KeyBuilder::new(family::ETH_LINE_OF).bytes_n(account).build()
}

/// `EthDeliver`, the singleton (rule version 18): the delivery's place.
pub fn eth_deliver() -> Vec<u8> {
    KeyBuilder::new(family::ETH_DELIVER).build()
}

/// `OutboxEntry[index]` (rule version 18): a pending entry.
pub fn outbox_entry(index: u64) -> Vec<u8> {
    KeyBuilder::new(family::OUTBOX_ENTRY).u64(index).build()
}

/// `OutboxState`, the singleton (rule version 18): the entries written.
pub fn outbox_state() -> Vec<u8> {
    KeyBuilder::new(family::OUTBOX_STATE).build()
}

/// `OutboxRegister[registerLine]` (rule version 18): a register's last
/// deadline.
pub fn outbox_register(register_line: u16) -> Vec<u8> {
    KeyBuilder::new(family::OUTBOX_REGISTER).u16(register_line).build()
}

/// `MainStage` (rule version 19): the decision the NETWORK account names
/// the Main Stage; absent while none is named.
pub fn main_stage() -> Vec<u8> {
    KeyBuilder::new(family::MAIN_STAGE).build()
}

/// `ResultExport[resultId]` (rule version 18, P61 1.31): a result's export,
/// its entry and PENDING or EXECUTED.
pub fn result_export(result_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::RESULT_EXPORT).b32(result_id).build()
}

/// `EntryJobs[index]` (rule version 18, P61 1.31): a pending entry's jobs,
/// in the order they were funded.
pub fn entry_jobs(index: u64) -> Vec<u8> {
    KeyBuilder::new(family::ENTRY_JOBS).u64(index).build()
}

/// `DeliveryJob[jobId]` (rule version 18, P61 1.31): one funder's bounty on
/// one entry.
pub fn delivery_job(job_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::DELIVERY_JOB).b32(job_id).build()
}

/// Currency locks use the creating transaction's derived identifier.
pub fn st_retirement() -> Vec<u8> {
    KeyBuilder::new(family::STANDING_RETIREMENT).build()
}
pub fn st_standing_pay(k0: &B32) -> Vec<u8> {
    KeyBuilder::new(family::STANDING_PAY).b32(k0).build()
}
pub fn st_seat(k0: &B32, k1: u16) -> Vec<u8> {
    KeyBuilder::new(family::SEAT).b32(k0).u16(k1).build()
}
pub fn st_seat_of(k0: &B32, k1: &B32) -> Vec<u8> {
    KeyBuilder::new(family::SEAT_OF).b32(k0).b32(k1).build()
}
pub fn st_store(k0: &B32) -> Vec<u8> {
    KeyBuilder::new(family::STORE).b32(k0).build()
}
pub fn st_store_holding(k0: &B32, k1: &B32) -> Vec<u8> {
    KeyBuilder::new(family::STORE_HOLDING).b32(k0).b32(k1).build()
}
pub fn st_day_seeds(k0: u32) -> Vec<u8> {
    KeyBuilder::new(family::DAY_SEEDS).u32(k0).build()
}
pub fn st_seed_cursor() -> Vec<u8> {
    KeyBuilder::new(family::SEED_CURSOR).build()
}
pub fn st_proven_day(k0: &B32, k1: u8) -> Vec<u8> {
    KeyBuilder::new(family::PROVEN_DAY).b32(k0).u8(k1).build()
}
pub fn st_participant(k0: &B32, k1: u16) -> Vec<u8> {
    KeyBuilder::new(family::PARTICIPANT).b32(k0).u16(k1).build()
}
pub fn st_participant_of(k0: &B32, k1: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PARTICIPANT_OF).b32(k0).b32(k1).build()
}
pub fn st_store_create_receipt(store_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::STORE_CREATE_RECEIPT).b32(store_id).build()
}

pub fn personal_lock(lock_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::PERSONAL_LOCK).b32(lock_id).build()
}
pub fn hash_lock(lock_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::HASH_LOCK).b32(lock_id).build()
}

/// `BridgeLine[lineId]` (rule version 18).
pub fn bridge_line(line_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::BRIDGE_LINE).b32(line_id).build()
}

/// `BridgeTransfer[n]` (rule version 18): a transfer in flight.
pub fn bridge_transfer(n: u64) -> Vec<u8> {
    KeyBuilder::new(family::BRIDGE_TRANSFER).u64(n).build()
}

/// `BridgeContract[addressWord]` (rule version 18): a contract's line.
pub fn bridge_contract(address_word: &B32) -> Vec<u8> {
    KeyBuilder::new(family::BRIDGE_CONTRACT).b32(address_word).build()
}

/// `BridgeState`, the singleton (rule version 18).
pub fn bridge_state() -> Vec<u8> {
    KeyBuilder::new(family::BRIDGE_STATE).build()
}

/// `BridgeSkip[(lineId, index, seq)]` (rule version 18): a deposit the
/// chain decided not to credit.
pub fn bridge_skip(line_id: &B32, index: u8, seq: u64) -> Vec<u8> {
    KeyBuilder::new(family::BRIDGE_SKIP).b32(line_id).u8(index).u64(seq).build()
}

pub fn outbound_authorization(event_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::OUTBOUND_AUTHORIZATION).b32(event_id).build()
}

pub fn queue(queue_id: u8) -> Vec<u8> {
    KeyBuilder::new(family::QUEUE).u8(queue_id).build()
}

/// `QueueItem[queueId, bucket, seq]`.
pub fn queue_item(queue_id: u8, bucket: u64, seq: u64) -> Vec<u8> {
    KeyBuilder::new(family::QUEUE_ITEM).u8(queue_id).u64(bucket).u64(seq).build()
}

/// `QueueBucket[queueId, bucket]`.
pub fn queue_bucket(queue_id: u8, bucket: u64) -> Vec<u8> {
    KeyBuilder::new(family::QUEUE_BUCKET).u8(queue_id).u64(bucket).build()
}

/// `WorkCursor[kind, subject]`.
pub fn work_cursor(kind: u16, subject: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WORK_CURSOR).u16(kind).b32(subject).build()
}

/// `RandaoState`, the singleton, under registrationRoot.
pub fn randao_state() -> Vec<u8> {
    KeyBuilder::new(family::RANDAO_STATE).build()
}

/// `RandaoMix[epoch]`, under registrationRoot.
pub fn randao_mix(epoch: u64) -> Vec<u8> {
    KeyBuilder::new(family::RANDAO_MIX).u64(epoch).build()
}

/// `ValidatorAuth[account]` (8.1): the account's applied authorization,
/// its keys' count and its roster weight.
pub fn validator_auth(account: &B32) -> Vec<u8> {
    KeyBuilder::new(family::VALIDATOR_AUTH).b32(account).build()
}

/// `KeyAuth[keyId]` (8.1): which account a validator key belongs to.
pub fn key_auth(key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::KEY_AUTH).b32(key_id).build()
}

/// `KeyAuthAt[(account, i)]` (8.1): an account's keys, NAMED and DROPPED.
pub fn key_auth_at(account: &B32, i: u8) -> Vec<u8> {
    KeyBuilder::new(family::KEY_AUTH_AT).b32(account).u8(i).build()
}

/// `CandidateAt[i]` (8.1): the roster's candidate list.
pub fn candidate_at(i: u32) -> Vec<u8> {
    KeyBuilder::new(family::CANDIDATE_AT).u32(i).build()
}

/// `RosterScan`, the singleton (8.1).
pub fn roster_scan() -> Vec<u8> {
    KeyBuilder::new(family::ROSTER_SCAN).build()
}

/// `Roster[day]` (8.1): a day's fixed roster.
pub fn roster(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::ROSTER).u32(day).build()
}

pub fn roster_handover(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::ROSTER_HANDOVER).u32(day).build()
}

/// `Checkpoint[epoch]` (8.4): this chain's checkpoint of the epoch.
pub fn checkpoint(epoch: u64) -> Vec<u8> {
    KeyBuilder::new(family::CHECKPOINT).u64(epoch).build()
}

/// `Participation[epoch]` (8.3): the epoch's first-inclusion bits.
pub fn participation(epoch: u64) -> Vec<u8> {
    KeyBuilder::new(family::PARTICIPATION).u64(epoch).build()
}

/// `Finality`, the singleton (8.4).
pub fn finality() -> Vec<u8> {
    KeyBuilder::new(family::FINALITY).build()
}

/// `FaultDay[day]` (8.5): the day's proven equivocating weight, whether it
/// is class S, and the bits of the keys proven, by roster index.
pub fn fault_day(day: u32) -> Vec<u8> {
    KeyBuilder::new(family::FAULT_DAY).u32(day).build()
}

/// `FaultRaise`, the singleton (8.5): the class-S raise under way, its day
/// and the next roster index.
pub fn fault_raise() -> Vec<u8> {
    KeyBuilder::new(family::FAULT_RAISE).build()
}

/// `ForeignKey[keyId]` (8.5, staged evidence): a key the roster does not
/// list, its BLS pubkey and the slot it was staged in.
pub fn foreign_key(key_id: &B32) -> Vec<u8> {
    KeyBuilder::new(family::FOREIGN_KEY).b32(key_id).build()
}

/// `EvidencePart[partHash]` (8.5, staged evidence): a part of an evidence
/// description, content-addressed by its hash, the slot it was staged in
/// and its bytes.
pub fn evidence_part(part_hash: &B32) -> Vec<u8> {
    KeyBuilder::new(family::EVIDENCE_PART).b32(part_hash).build()
}

/// `StagedAt[seq]` (8.5, staged evidence): the expiry queue, an entry for
/// each staged write: what it is (1 a ForeignKey by keyId, 2 an
/// EvidencePart by partHash), its id and the write's slot.
pub fn staged_at(seq: u32) -> Vec<u8> {
    KeyBuilder::new(family::STAGED_AT).u32(seq).build()
}

/// `StagedScan`, the singleton (8.5, staged evidence): the expiry queue's
/// next entry to append and its oldest entry, where the deletion starts.
pub fn staged_scan() -> Vec<u8> {
    KeyBuilder::new(family::STAGED_SCAN).build()
}

/// `AccountKeys[account]` (8.1): an account's NAMED keys ascending by keyId
/// and, for an identity, its bound wallets ascending, what the roster fix
/// reads of an admitted account.
pub fn account_keys(account: &[u8; 32]) -> Vec<u8> {
    KeyBuilder::new(family::ACCOUNT_KEYS).b32(account).build()
}

/// `LapseSweep`, the singleton (8.1): the lapse sweep under way, from the
/// last fix that passed over a lapsed entry, its lease time and next index.
pub fn lapse_sweep() -> Vec<u8> {
    KeyBuilder::new(family::LAPSE_SWEEP).build()
}

/// `LapseBits[chunk]` (8.1, draft C): the fix's marks of its lapsed
/// entries, 32,000 list indices a chunk.
pub fn lapse_bits(chunk: u32) -> Vec<u8> {
    KeyBuilder::new(family::LAPSE_BITS).u32(chunk).build()
}

/// `AuthSource[account]` (8.1): how an account last
/// authorized from rule version 2 on, 1 GRANT or 2 CHAIN, and the
/// Ethereum block and authVersion it named.
pub fn auth_source(account: &[u8; 32]) -> Vec<u8> {
    KeyBuilder::new(family::AUTH_SOURCE).b32(account).build()
}

/// `FenceScan`, the singleton (rule version 12): the fence's
/// cursor over the candidate list, from rule version 12's activation until
/// it reaches 0.
pub fn fence_scan() -> Vec<u8> {
    KeyBuilder::new(family::FENCE_SCAN).build()
}

pub fn runner_opt_in(champion: &B32, principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::RUNNER_OPT_IN).b32(champion).b32(principal).build()
}

pub fn watcher(champion: &B32, principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::WATCHER).b32(champion).b32(principal).build()
}

pub fn executor(champion: &B32, principal: &B32) -> Vec<u8> {
    KeyBuilder::new(family::EXECUTOR).b32(champion).b32(principal).build()
}

/// The latest organization mandate for this champion, including a suspended one.
pub fn mandate(champion: &B32) -> Vec<u8> {
    KeyBuilder::new(family::MANDATE).b32(champion).build()
}

pub fn founder_resignation(champion: &B32) -> Vec<u8> {
    KeyBuilder::new(family::FOUNDER_RESIGNATION).b32(champion).build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(class_of(&randao_mix(1)), RootClass::Registration);
        assert_eq!(class_of(&randao_state()), RootClass::Registration);
        assert_eq!(class_of(&principal(&[1; 32])), RootClass::App);
        assert_eq!(class_of(&[0x0C]), RootClass::App, "no family");
        assert_eq!(family_of(&balance(HolderKind::Principal, &[1; 32], &[2; 32])), Some(family::BALANCE));
    }

    #[test]
    fn widths() {
        assert_eq!(balance(HolderKind::Address, &[1; 32], &[2; 32]).len(), 2 + 1 + 32 + 32);
        assert_eq!(nonce(&[1; 32], &[2; 32], 3).len(), 2 + 68);
        assert_eq!(rating(&[1; 32], 1, 1, &[2; 32], &[3; 32]).len(), 2 + 98);
        assert_eq!(rating_by_target(1, &[2; 32], 1, &[3; 32], &[1; 32]).len(), 2 + 98);
        assert_eq!(rater_budget(&[1; 32], 2).len(), 2 + 33);
        assert_eq!(rating_total(1, &[2; 32], 1, &[3; 32]).len(), 2 + 66);
        assert_eq!(queue_item(1, 2, 3).len(), 2 + 17);
        assert_eq!(handle("abc"), [0x01, 0x05, 0, 0, 0, 3, b'a', b'b', b'c']);
        let d = DelegationKey {
            scope: 2,
            holder: [1; 32],
            collection: [2; 20],
            delegate: [3; 20],
            use_case: 1,
            all_tokens: 1,
            token_id: [0; 32],
        };
        assert_eq!((d.record().len(), d.by_delegate().len(), d.by_collection().len()), (110, 110, 110));
        assert_eq!(delegation(2, &[1; 32], &[2; 20], &[3; 20], 1, 1, &[0; 32]), d.record());
        assert_eq!(delegation_by_delegate(&[3; 20], 2, &[1; 32], &[2; 20], 1, 1, &[0; 32]), d.by_delegate());
        assert_eq!(delegation_by_collection(&[2; 20], 2, &[1; 32], &[3; 20], 1, 1, &[0; 32]), d.by_collection());
        assert_eq!(identity_import(), [0x01, 0x15]);
        assert_eq!(left_at(&[7; 20]).len(), 22);
    }

    /// The AI row's keys (P61 1.17, 4.3): Provider 34 bytes, ServingKey 36,
    /// ServingKeyOwner 34, each in the app tree, as the vectors give them.
    #[test]
    fn the_ai_rows_keys() {
        let a = chain_tx::hash::unhex32("0x000000000000000000000000cd2a3d9f938e13cd947ec05abc7fe734df8dd826").unwrap();
        let k = provider(&a);
        assert_eq!(chain_tx::hash::hex(&k), "0x1202000000000000000000000000cd2a3d9f938e13cd947ec05abc7fe734df8dd826");
        assert_eq!((k.len(), serving_key(&a, 7).len(), serving_key_owner(&[9; 32]).len()), (34, 36, 34));
        assert_eq!(serving_key(&a, 0x0102)[34..], [1, 2]);
        for key in [k, serving_key(&a, 0), serving_key_owner(&[9; 32])] {
            assert_eq!(class_of(&key), RootClass::App);
        }
        assert_eq!((family::PROVIDER, family::SERVING_KEY, family::SERVING_KEY_OWNER), (0x1202, 0x1203, 0x1211));
    }

    /// The model list's key (6529 AI's part A): ModelEntry, 34 bytes, in
    /// the app tree, as the vectors give it.
    #[test]
    fn the_model_lists_key() {
        let id = chain_tx::hash::unhex32("0xf35886e395f2d78e52b862b891381a467ed40177ecc56344a046e9f8dea36ed3").unwrap();
        let k = model_entry(&id);
        assert_eq!(chain_tx::hash::hex(&k), "0x1201f35886e395f2d78e52b862b891381a467ed40177ecc56344a046e9f8dea36ed3");
        assert_eq!((k.len(), class_of(&k), family::MODEL_ENTRY), (34, RootClass::App, 0x1201));
    }

    /// The paid channels' keys (rule version 15): a Channel, 34 bytes, and
    /// its Balance at holder kind 7, 67, both in the app tree, as 6529 AI's
    /// vectors give them.
    #[test]
    fn the_paid_channels_keys() {
        let id = chain_tx::hash::unhex32("0xaf500dcc702aa2484f73bb92f95ba4518b350b3772827bcbce4903324ac0f6a8").unwrap();
        let asset =
            chain_tx::hash::unhex32("0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e").unwrap();
        let k = channel(&id);
        assert_eq!(chain_tx::hash::hex(&k), "0x1204af500dcc702aa2484f73bb92f95ba4518b350b3772827bcbce4903324ac0f6a8");
        assert_eq!((k.len(), class_of(&k), family::CHANNEL), (34, RootClass::App, 0x1204));
        let b = channel_balance(&id, &asset);
        assert_eq!(
            chain_tx::hash::hex(&b),
            "0x090107af500dcc702aa2484f73bb92f95ba4518b350b3772827bcbce4903324ac0f6a8\
             805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e"
        );
        assert_eq!((b.len(), HolderKind::Channel as u8, HolderKind::Channel.open_in_v1()), (67, 7, false));
    }

    /// Founder-run champions' keys (rule version 17): a
    /// Champion, 34 bytes, and a ChampionStore, 35, both in the app tree,
    /// for 6529 AI's vectors' champion.
    #[test]
    fn the_champions_keys() {
        let c = chain_tx::hash::unhex32("0x4e6a2c01287f9b79a2a2046cc0306c3369c4c1e82f60f74a035d4a187be8e517").unwrap();
        let k = champion(&c);
        assert_eq!(chain_tx::hash::hex(&k), "0x14014e6a2c01287f9b79a2a2046cc0306c3369c4c1e82f60f74a035d4a187be8e517");
        assert_eq!((k.len(), class_of(&k), family::CHAMPION), (34, RootClass::App, 0x1401));
        let s = champion_store(&c, 3);
        assert_eq!(chain_tx::hash::hex(&s), "0x14234e6a2c01287f9b79a2a2046cc0306c3369c4c1e82f60f74a035d4a187be8e51703");
        assert_eq!((s.len(), class_of(&s), family::CHAMPION_STORE), (35, RootClass::App, 0x1423));
        let at = champion_at(7);
        assert_eq!(chain_tx::hash::hex(&at), "0x142500000007");
        assert_eq!((class_of(&at), class_of(&champion_scan())), (RootClass::App, RootClass::App));
        assert_eq!(champion_scan(), vec![0x14, 0x26]);
        // Champion key creation's (rule version 18, proposed): 34 bytes.
        let r = champion_release(&c);
        assert_eq!(chain_tx::hash::hex(&r), "0x14274e6a2c01287f9b79a2a2046cc0306c3369c4c1e82f60f74a035d4a187be8e517");
        assert_eq!((r.len(), class_of(&r), family::CHAMPION_RELEASE), (34, RootClass::App, 0x1427));
        // A term's key, 38 bytes, its term big-endian, and the last list,
        // 34.
        let t = champion_term_key(&c, 0x0102_0304);
        assert_eq!(
            chain_tx::hash::hex(&t),
            "0x14284e6a2c01287f9b79a2a2046cc0306c3369c4c1e82f60f74a035d4a187be8e51701020304"
        );
        assert_eq!((t.len(), class_of(&t), family::CHAMPION_TERM_KEY), (38, RootClass::App, 0x1428));
        let l = champion_list_last(&c);
        assert_eq!(chain_tx::hash::hex(&l), "0x14294e6a2c01287f9b79a2a2046cc0306c3369c4c1e82f60f74a035d4a187be8e517");
        assert_eq!((l.len(), class_of(&l), family::CHAMPION_LIST_LAST), (34, RootClass::App, 0x1429));
    }

    /// The approvals' key (rule version 18, row 18): EthApprovalProven,
    /// the wallet and the changeId, 54 bytes in the app tree, for the
    /// Sepolia test Safe's kind 1 approval.
    #[test]
    fn the_approvals_key() {
        let wallet: [u8; 20] =
            chain_tx::hash::unhex("0x2ac836ee061fadf0d94f9a3c3c9f5a021229b80b").unwrap().try_into().unwrap();
        let change =
            chain_tx::hash::unhex32("0xbac0ef1616f8b55aac91a9a3e6fa14e887de3537db30477be308acea5006b186").unwrap();
        let k = eth_approval_proven(&wallet, &change);
        assert_eq!(
            chain_tx::hash::hex(&k),
            "0x01292ac836ee061fadf0d94f9a3c3c9f5a021229b80b\
             bac0ef1616f8b55aac91a9a3e6fa14e887de3537db30477be308acea5006b186"
        );
        assert_eq!((k.len(), class_of(&k), ETH_APPROVAL_PROVEN_FAMILY), (54, RootClass::App, 0x0129));
        assert_eq!(family_of(&k), Some(ETH_APPROVAL_PROVEN_FAMILY));
    }

    /// The delegate vectors (chain-tx's pinned copy of
    /// vectors-delegates.json) and their contract wallet W, as their
    /// parties name it.
    fn delegate_vectors() -> (serde_json::Value, [u8; 20]) {
        let v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../chain-tx/vectors/spec/vectors-delegates.json")).unwrap();
        let w: [u8; 20] = chain_tx::hash::unhex(v["parties"]["W"].as_str().unwrap()).unwrap().try_into().unwrap();
        (v, w)
    }

    /// The delegate's key (rule version 19, proposed): WalletDelegate, the
    /// wallet's 20 bytes, 22 bytes in the app tree, as the delegate
    /// vectors' record has it for their contract wallet W.
    #[test]
    fn the_delegates_key() {
        let (v, wallet) = delegate_vectors();
        let k = wallet_delegate(&wallet);
        assert_eq!((&k[..2], &k[2..]), (&[0x01, 0x2a][..], &wallet[..]));
        assert_eq!(v["record"]["key"], chain_tx::hash::hex(&k));
        assert_eq!((k.len(), class_of(&k), WALLET_DELEGATE_FAMILY), (22, RootClass::App, 0x012A));
        assert_eq!(family_of(&k), Some(WALLET_DELEGATE_FAMILY));
    }

    /// A waiting change's terms (rule version 19, proposed): PendingTerms,
    /// keyed by the account, 34 bytes in the app tree, here the delegate
    /// vectors' contract wallet W's address word.
    #[test]
    fn the_pending_terms_key() {
        let mut account = [0u8; 32];
        account[12..].copy_from_slice(&delegate_vectors().1);
        let k = pending_terms(&account);
        assert_eq!((&k[..2], &k[2..]), (&[0x01, 0x38][..], &account[..]));
        assert_eq!((k.len(), class_of(&k), PENDING_TERMS_FAMILY), (34, RootClass::App, 0x0138));
        assert_eq!(family_of(&k), Some(PENDING_TERMS_FAMILY));
    }

    #[test]
    fn holder_kinds() {
        // 21, BRIDGE_LOCK, is the bridge's (P61 1.26, rule version 18), which
        // row 18 opens. The pools reserve 23 and 24.
        for v in (1..=15u8).chain([21, 23, 24, 27]) {
            assert_eq!(HolderKind::from_u8(v).map(|k| k as u8), Some(v));
        }
        for v in [0, 16, 20, 22, 25, 26, 28] {
            assert_eq!(HolderKind::from_u8(v), None);
        }
        let open: Vec<u8> =
            (1..=15u8).chain([21, 23, 24, 27]).filter(|&v| HolderKind::from_u8(v).unwrap().open_in_v1()).collect();
        assert_eq!(open, vec![1, 2, 3, 4, 11, 15, 27]);
    }
}
