//! Result codes (the network P40 §4) and the field detail of §2.6.
//!
//! A refusal at admission keeps the nonce and costs nothing. Codes
//! 0x01xx-0x03xx belong to that family, but a handler can return the same
//! code after admission and still incur a charge. To tell whether a fee
//! was paid, use the operation, signer and step, or read the receipt.
//! Codes are consensus. Names and messages are for display and do not
//! activate a rule. A code once assigned is never reused.

// The registry of P40 §4.2 and §4.3, every code with its name, and the codes
// CHAIN-SPEC (P61) adds.
// Success.
pub const OK: u16 = 0x0000;

// Inadmissible: encoding, domain and schema.
pub const MALFORMED: u16 = 0x0101;
pub const TRAILING_BYTES: u16 = 0x0102;
pub const OVERSIZE: u16 = 0x0103;
pub const WRONG_NETWORK: u16 = 0x0104;
pub const UNKNOWN_SCHEMA: u16 = 0x0105;
pub const UNKNOWN_OP: u16 = 0x0106;
pub const UNKNOWN_VERSION: u16 = 0x0107;
pub const RULE_VERSION_NOT_ACCEPTED: u16 = 0x0108;
pub const FIELD_BOUND: u16 = 0x0109;
pub const BAD_ENUM: u16 = 0x010A;
pub const BAD_TEXT: u16 = 0x010B;
pub const UNSORTED_SET: u16 = 0x010C;
pub const FIELD_RULE: u16 = 0x010D;
pub const HEADER_RULE: u16 = 0x010E;
pub const SIGNATURE_LIST: u16 = 0x010F;
pub const SYSTEM_TYPE: u16 = 0x0110;
pub const BAD_CID: u16 = 0x0111;

// Inadmissible: authentication and signer resolution.
pub const BAD_SIGNATURE: u16 = 0x0201;
pub const NONCANONICAL_SIGNATURE: u16 = 0x0202;
pub const KEY_CLASS: u16 = 0x0203;
pub const KEY_TYPE_NOT_ALLOWED: u16 = 0x0204;
pub const KEY_NOT_BOUND: u16 = 0x0205;
pub const KEY_REVOKED: u16 = 0x0206;
pub const GRANT_INACTIVE: u16 = 0x0207;
pub const OP_NOT_GRANTED: u16 = 0x0208;
pub const PRINCIPAL_INACTIVE: u16 = 0x0209;
/// P40's code, which CHAIN-SPEC 5.7 gives at step 9 to a principal the
/// binding step has marked and not yet run, to a MERGING one, and to
/// IDENTITY_CREATE while the step lags.
pub const PRINCIPAL_RECONCILING: u16 = 0x020A;
pub const PROXY_KEY_NOT_ALLOWED: u16 = 0x020B;
pub const PRE_IDENTITY_OP: u16 = 0x020C;
pub const WALLET_ONLY_OP: u16 = 0x020D;
pub const NAMESPACE_NOT_OWN: u16 = 0x020E;
pub const CONTRACT_PROOF_INVALID: u16 = 0x020F;
pub const WEBAUTHN_CLIENT_DATA: u16 = 0x0210;
pub const WEBAUTHN_FLAGS: u16 = 0x0211;
/// The signers break the minimal-set rule of a policy's class rule, a
/// shared account's or an identity's (CHAIN-SPEC 1.9).
pub const SIGNER_THRESHOLD: u16 = 0x0212;
/// A tip on a transaction of an account whose policy is in force, from
/// signers that do not meet its MONEY rule (CHAIN-SPEC 1.9, step 9).
pub const TIP_NEEDS_MONEY: u16 = 0x0213;
/// A transaction that counts against its account's daily fee allowance,
/// past `policyFeePerDay` (CHAIN-SPEC 1.9, step 9). No detail.
pub const FEE_ALLOWANCE_SPENT: u16 = 0x0214;
/// A keyType-5 or keyType-6 key description that does not decode: the
/// point, `req` or the rpId (rule version 9, `passkeys`). Step 8's,
/// naming the signature entry.
pub const KEY_DESC: u16 = 0x0215;
/// An EVERYDAY operation, signed by signers that meet EVERYDAY alone,
/// while the wallet is locked (rule version 9, `wallet_rules`). Step 9's,
/// so free.
pub const WALLET_LOCKED: u16 = 0x0216;
/// An EVERYDAY payment over what the bucket holds, or one that would leave
/// the wallet below `everydayReserve` after its fee (rule version 9,
/// `wallet_rules`). Step 9's, naming body field 2, the amount.
pub const OVER_DAILY_LIMIT: u16 = 0x0217;
/// A WALLET_LOCK that would change nothing, or a LOCK by a member on its
/// cooldown (rule version 9, `wallet_rules`). Step 9's, naming body
/// field 1.
pub const LOCK_REFUSED: u16 = 0x0218;
/// A wallet's own rules record, `AccountPolicy[ADDRESS W]`, that doesn't
/// read as a wallet's: not `schemaVersion` 2's value, cut short, or with
/// fields that don't fit (`wallet_record`). Steps 8 and 9 refuse the
/// wallet's transaction, so it is free; no detail.
pub const WALLET_POLICY_UNREADABLE: u16 = 0x0219;
/// A key-side signer whose address's Receivable marks it as signing by
/// approval (APPROVAL_SIGNER): a wallet that signed by approval never
/// signs by key (rule version 18, `approvals`). Step 8's, naming the
/// signature entry; a validator authorization's names its wallet
/// signature, field 9.
pub const KEY_ON_APPROVAL_WALLET: u16 = 0x021A;
/// A keyType-3 entry whose address has a Receivable of a key signer: a
/// wallet that signed by key never signs by approval (rule version 18,
/// `approvals`). Step 8's, naming the signature entry.
pub const APPROVAL_ON_KEY_WALLET: u16 = 0x021B;

// Inadmissible: envelope state.
pub const NONCE: u16 = 0x0301;
pub const NOT_YET_VALID: u16 = 0x0302;
pub const EXPIRED: u16 = 0x0303;
pub const VALIDITY_TOO_LONG: u16 = 0x0304;
pub const FEE_UNCOVERED: u16 = 0x0305;
pub const SPONSOR_INVALID: u16 = 0x0306;
pub const SPONSOR_CAP: u16 = 0x0307;
pub const SPONSOR_NOT_ELIGIBLE: u16 = 0x0308;
pub const FEE_MODE_NOT_ALLOWED: u16 = 0x0309;
pub const WORK_TOO_HIGH: u16 = 0x030A;
pub const BLOCK_WORK_FULL: u16 = 0x030B;
pub const BLOCK_LIMIT: u16 = 0x030C;

// Mempool policy only; never a block verdict.
pub const NONCE_WINDOW: u16 = 0x0381;
pub const PENDING_CAP: u16 = 0x0382;
pub const REPLACEMENT_UNDERPRICED: u16 = 0x0383;
pub const UNDERPRICED: u16 = 0x0384;
pub const MEMPOOL_TTL: u16 = 0x0385;

// A validator message or system transaction refused.
pub const VMSG_KEY_UNKNOWN: u16 = 0x0401;
pub const VMSG_DUPLICATE: u16 = 0x0402;
pub const VMSG_EPOCH: u16 = 0x0403;
pub const VMSG_BLOCK_HASH: u16 = 0x0404;
pub const VMSG_DELISTED: u16 = 0x0405;
pub const VMSG_BAD_SIGNATURE: u16 = 0x0406;
pub const VMSG_BLOCK_LIMIT: u16 = 0x0407;
pub const VMSG_EXIT_RECORDED: u16 = 0x0408;
pub const VMSG_KEY_TYPE: u16 = 0x0409;
pub const SYSTEM_TX_MISMATCH: u16 = 0x0410;
pub const ETH_UPDATE_INVALID: u16 = 0x0411;
/// A block's TDH_DAILY_APPLY for the wrong day or before its hour
/// (CHAIN-SPEC 5.3).
pub const TDH_APPLY_INVALID: u16 = 0x0412;
/// A block whose VOTES item holds a vote for a day whose settle has
/// started (CHAIN-SPEC 7.3, 2.8): block validity, which execution checks.
pub const VOTE_DAY_CLOSED: u16 = 0x0413;
/// A block whose VOTES holds a vote for slot 0, the anchor's, which no
/// committee holds (W_0 = 0), is invalid (CHAIN-SPEC 7.3).
pub const VOTE_SLOT_ZERO: u16 = 0x0414;
/// A block whose slot, header field 3, is not above its parent's: invalid
/// at 2.8's copy step 4, before its signature and before slot processing,
/// with header field 3 as its detail (CHAIN-SPEC 2.8, 2.2).
pub const SLOT_NOT_ABOVE_PARENT: u16 = 0x0415;
/// A header rule of 2.8 that fails for field 1, 2, 4, 11 or 13 makes the
/// block invalid, the field as its detail (CHAIN-SPEC 2.8, 2.2). Field 13's
/// item is 0 when its entries are not one per fee resource, ascending;
/// else the 1-based position of the first entry execution's differs from,
/// bit 0x8000 set when its baseFee differs. The checks are the frame's.
/// The registry's name is HEADER_FIELD; the constant is HEADER_FIELD_RULE,
/// as `HEADER_FIELD` is P40 §2.6's detail field base (0x100), which
/// `Reject::header` reads here and chain-node's tests/mempool_vectors.rs
/// reads as `codes::HEADER_FIELD + 7` (the reference and frame5).
/// chain-node relies on this name.
pub const HEADER_FIELD_RULE: u16 = 0x0416;
/// A block whose state commitment, header field 8, or results' root,
/// field 10, is not execution's: invalid at validity step 6, the field as
/// its detail (CHAIN-SPEC 2.8, 2.2).
pub const EXECUTION_MISMATCH: u16 = 0x0417;
// Rule version 5 (CHAIN-SPEC 8.10, 5.3; the one-chain design 2.3): what
// makes a block invalid in its SYSTEM section's TDH_ATTEST items and its
// TDH_DAILY_APPLY. Nothing gives them before rule version 5, where
// SystemItem kind 2 is unknown (0x0410 SYSTEM_TX_MISMATCH, as a kind
// unknown at the block's rule version stays). The checks are chain-exec's
// and chain-block's.
/// A TDH_ATTEST whose round is not the block's UTC day.
pub const TDH_ATTEST_ROUND: u16 = 0x0418;
/// A TDH_ATTEST whose day is outside the pending window, `next - 1 ..
/// next + tdhPendingDays - 1`, `next` the day the chain applies next.
pub const TDH_ATTEST_WINDOW: u16 = 0x0419;
/// A TDH_ATTEST whose day starts (00:00 UTC) after the block's time.
pub const TDH_ATTEST_DAY_NOT_STARTED: u16 = 0x041A;
/// A TDH_ATTEST with a set bit that is not a key of Roster(round), or a
/// bitlist not of the roster's length.
pub const TDH_ATTEST_SIGNER: u16 = 0x041B;
/// A TDH_ATTEST whose aggregate does not verify.
pub const TDH_ATTEST_SIGNATURE: u16 = 0x041C;
/// A TDH_ATTEST naming a key that already holds another dayRoot for that
/// (day, round), ABSTAIN aside.
pub const TDH_ATTEST_ROOT_HELD: u16 = 0x041D;
/// A TDH_ATTEST with no key new to its (day, round).
pub const TDH_ATTEST_NOTHING_NEW: u16 = 0x041E;
/// A block with more than tdhAttestItemsMax TDH_ATTEST items.
pub const TDH_ATTEST_ITEMS: u16 = 0x041F;
/// A TDH_ATTEST with more than tdhAttestKeysMax keys new to its (day,
/// round).
pub const TDH_ATTEST_KEYS: u16 = 0x0420;
/// A SYSTEM section out of order: every TDH_ATTEST first, then at most one
/// TDH_DAILY_APPLY.
pub const SYSTEM_ORDER: u16 = 0x0421;
/// A TDH_DAILY_APPLY under tdhAgreeMode 1 whose item is not
/// `TdhPassed[(cycleDay, the block's day)]` after the block's attestations.
pub const TDH_APPLY_NOT_PASSED: u16 = 0x0422;
/// An AUTH item in a block that carries a TDH_DAILY_APPLY, from rule
/// version 5 whatever tdhAgreeMode is: the block is judged by its contents,
/// before any item runs.
pub const TDH_APPLY_WITH_AUTH: u16 = 0x0423;
/// Rule version 13's head attestations (P61 "Ethereum input: rule version
/// 13", requested after 0x0423), each a block's verdict: an
/// ETH_HEAD_ATTEST whose head breaks a rule of check 2, the detail the
/// rule's number, 1 to 7.
pub const ETH_ATTEST_HEAD: u16 = 0x0424;
/// An ETH_HEAD_ATTEST whose round is not the block's UTC day.
pub const ETH_ATTEST_ROUND: u16 = 0x0425;
/// An ETH_HEAD_ATTEST whose round has no roster, or whose bitlist is not
/// the roster's length or sets a bit at n or above.
pub const ETH_ATTEST_SIGNER: u16 = 0x0426;
/// An ETH_HEAD_ATTEST whose aggregate does not verify.
pub const ETH_ATTEST_SIGNATURE: u16 = 0x0427;
/// An ETH_HEAD_ATTEST with no bit set, or no set key new to its (number,
/// round).
pub const ETH_ATTEST_NOTHING_NEW: u16 = 0x0428;
/// A block with more than ethAttestItemsMax ETH_HEAD_ATTEST items.
pub const ETH_ATTEST_ITEMS: u16 = 0x0429;
/// An ETH_HEAD_ATTEST that opens a (number, round) pair while EthClean
/// holds 64.
pub const ETH_ATTEST_FULL: u16 = 0x042A;
/// The listed contracts' block codes (P61 1.24, "Listed contracts on the
/// Ethereum input", rule version 18, proposed), each a block's verdict: an
/// ETH_EVENTS item whose head is not the committed head (detail 1), whose
/// head has no event left (2), or whose `first` is not the count delivered
/// (3).
pub const ETH_EVENTS_HEAD: u16 = 0x042B;
/// An ETH_EVENTS event that breaks the item's check 2; the detail its
/// 1-based place.
pub const ETH_EVENTS_FORM: u16 = 0x042C;
/// An ETH_EVENTS item whose links do not reach `EthDeliver.expect`.
pub const ETH_EVENTS_LINK: u16 = 0x042D;
/// A second ETH_EVENTS item in a block.
pub const ETH_EVENTS_ITEMS: u16 = 0x042E;
/// Delayed large payments (P61, rule version 17), each step 9's, free: a
/// payment of a wallet with an EVERYDAY rule, under MONEY, past its window
/// (the field the count table names, or header field 15 for a tip); a
/// fifth live hold; a hold with the same holdId live; an operation that is
/// no payment held, or a wallet with no EVERYDAY rule holding (field 1),
/// or an operation that can debit the currency with no arm; a CANCEL with
/// no such hold.
pub const OVER_WINDOW: u16 = 0x042F;
pub const HOLD_FULL: u16 = 0x0430;
pub const HOLD_EXISTS: u16 = 0x0431;
pub const NOT_A_PAYMENT: u16 = 0x0432;
pub const NO_SUCH_HOLD: u16 = 0x0433;

// Failed: generic.
pub const STALE_VERSION: u16 = 0x1001;
pub const NOT_FOUND: u16 = 0x1002;
pub const ALREADY_EXISTS: u16 = 0x1003;
pub const NOT_AUTHORIZED_FOR_OBJECT: u16 = 0x1004;
pub const OUT_OF_SCOPE: u16 = 0x1005;
pub const LIMIT: u16 = 0x1006;
pub const INSUFFICIENT_BALANCE: u16 = 0x1007;
pub const ARITHMETIC: u16 = 0x1008;
pub const WORK_EXHAUSTED: u16 = 0x1009;
pub const DEPOSIT_UNPAID: u16 = 0x100A;
pub const FROZEN: u16 = 0x100B;
pub const NO_CHANGE: u16 = 0x100C;
pub const OVER_GRANT_BUDGET: u16 = 0x100D;
pub const EXPIRED_AT_EXECUTION: u16 = 0x100E;
pub const TARGET_INACTIVE: u16 = 0x100F;
pub const NOT_ANCHOR: u16 = 0x1010;
pub const ALLOWANCE_INSUFFICIENT: u16 = 0x1011;

// Failed: external evidence.
pub const STALE_REFERENCE: u16 = 0x1101;
pub const INVALID_PROOF: u16 = 0x1102;
pub const ALREADY_CONSUMED: u16 = 0x1103;
pub const CYCLE_NOT_APPLIED: u16 = 0x1104;
pub const INPUT_FROZEN: u16 = 0x1105;

// Failed: per module (0x2000 + module << 8).
pub const ADDRESS_BOUND: u16 = 0x2101;
pub const CLUSTER_BOUND: u16 = 0x2102;
pub const HANDLE_TAKEN: u16 = 0x2103;
pub const HANDLE_RESERVED: u16 = 0x2104;
pub const LEGACY_UNKNOWN: u16 = 0x2105;
pub const LEGACY_SIGNER: u16 = 0x2106;
pub const LEGACY_EXPIRED: u16 = 0x2107;
pub const ANCHOR_NOT_BOUND: u16 = 0x2108;
// P40's 0x2108 stays ANCHOR_NOT_BOUND; CHAIN-SPEC's identity codes follow.
/// A HELD identity's transaction other than IDENTITY_KEEP and
/// IDENTITY_LEAVE, or one of those two for an identity not HELD
/// (CHAIN-SPEC 5.7, step 9).
pub const IDENTITY_HELD: u16 = 0x2109;
/// No TDH day has been applied yet (CHAIN-SPEC 1.12, 5.5).
pub const TDH_NOT_APPLIED: u16 = 0x210A;
/// An IDENTITY_KEEP from a wallet not in the Hold's seniors, a second KEEP
/// of a round, or a KEEP while the Hold is contested (CHAIN-SPEC 5.7, step
/// 9).
pub const KEEP_CLOSED: u16 = 0x210B;
/// A transaction whose principal has merged into another (step 9), or a
/// RATING_SET that raises or creates a rating of a MERGING or MERGED target
/// (its handler) (CHAIN-SPEC 5.7).
pub const MERGED: u16 = 0x210C;
/// The identity import has not completed (P61 1.14, rule version 6): step
/// 9's first identity check, inadmissible and free, detail 0.
pub const IMPORT_RUNNING: u16 = 0x210D;
/// A wallet removed from an identity within `rejoinWaitMs` creates an
/// identity, or joins one other than the one it left (1.14).
pub const REJOIN_WAIT: u16 = 0x210E;
/// IDENTITY_JOIN to an identity of `maxWalletsPerIdentity` wallets (1.14).
pub const IDENTITY_FULL: u16 = 0x210F;
/// IDENTITY_REMOVE of an identity's last wallet (1.14).
pub const LAST_WALLET: u16 = 0x2110;
/// IDENTITY_REMOVE of a wallet not bound to the identity (1.14).
pub const NOT_IN_IDENTITY: u16 = 0x2111;
/// IDENTITY_REMOVE of a wallet other than the one that signs it (1.14): a
/// bound wallet removes only itself.
pub const REMOVE_NOT_SELF: u16 = 0x2112;
/// IDENTITY_MERGE of an identity p or q whose RaterBudget of a matter is
/// above its cap (P61, identity merges, rule version 10: handler check 5).
pub const MERGE_OVER_CAP: u16 = 0x2113;
/// IDENTITY_MERGE while a merge into p or into q is under way (handler
/// check 1).
pub const MERGE_RUNNING: u16 = 0x2114;
/// IDENTITY_MERGE whose list leaves a wallet of either side unsigned (the
/// F2/F3 lead's ruling: a side with no identity policy needs every bound
/// wallet): step 9's, inadmissible and free, naming the signature list.
pub const MERGE_NOT_ALL_SIGNED: u16 = 0x2115;
/// The identity control rule: a control change, or a cancel of one, signed
/// by a wallet of the identity that is not senior; the detail names its
/// signature entry.
pub const NOT_SENIOR: u16 = 0x2116;
/// The identity control rule: a control change that would wait while its
/// proposing wallet has two of the identity's pending changes, or the
/// identity has 32.
pub const CHANGE_LIMIT: u16 = 0x2117;
/// IDENTITY_MERGE while p, the identity that stays, has lent TDH in use:
/// its PtdhHolder's `usedRep`, `usedNic` or `usedWaveRep` above 0 (P61,
/// identity merges, rule version 10, with P65's row: handler check 8).
pub const MERGE_TDH_LENT: u16 = 0x2118;
/// WALLET_DELEGATE_RENOUNCE whose signer is not the wallet's delegate, or
/// for a wallet with no record (P61 "A contract wallet's delegate: rule
/// version 19", proposed; `wallet_delegates`). A handler's failure,
/// charged, naming field 1.
pub const NOT_DELEGATE: u16 = 0x211A;
/// WALLET_DELEGATE_SET naming the zero address, an end, for a wallet that
/// has no delegate: no record, or one whose delegate is zero (rule version
/// 19, `wallet_delegates`). A handler's failure, charged, naming field 1,
/// and no record is written.
pub const NO_DELEGATE: u16 = 0x211B;
/// DELEGATION_REVOKE of no record (1.14).
pub const DELEGATION_ABSENT: u16 = 0x2120;
/// DELEGATION_REVOKE by an identity of a wallet-scope record of a wallet
/// not bound to it (1.14).
pub const NOT_DELEGATOR: u16 = 0x2121;
/// DELEGATION_MANAGER_SET or DELEGATION_MANAGER_REVOKE by a wallet that is
/// no live manager of the holder for the collection, or for an identity
/// holder that is not an ACTIVE PERSON (rule version 10).
pub const NOT_MANAGER: u16 = 0x2122;
/// A delegation record whose term the identity extras refuse: DELEGATION_SET
/// or DELEGATION_MANAGER_SET with an expiry of 0, at or before the block's
/// time, or more than 366 days after it, or a manager's past its own
/// appointment's.
pub const DELEGATION_TERM: u16 = 0x2123;
/// A 997 record (a primary address) that is not an identity's own: signed
/// with principal zero, or naming a wallet not bound to the identity.
pub const PRIMARY_NOT_BOUND: u16 = 0x2124;
/// APPROVAL_PROVE's word or the wallet's code shows an approval the caller
/// rule does not count; its detail names the field alone, `field << 16`
/// (P61 "6529 Approvals v2 on Ethereum: rule version 18", proposed;
/// `approvals`). A handler's failure, charged.
pub const APPROVER_NOT_COUNTED: u16 = 0x2125;
/// APPROVAL_PROVE for a wallet whose Receivable marks it as a key signer:
/// a wallet that signed by key never signs by approval (rule version 18,
/// `approvals`). A handler's failure, charged, naming field 1.
pub const APPROVER_SIGNS_BY_KEY: u16 = 0x2128;
/// HANDLE_CLAIM of a 3 or 4 byte handle while the currency is $fake6529
/// (P61, rule version 8's handle limits), naming field 1.
pub const HANDLE_TOO_SHORT: u16 = 0x2130;
/// HANDLE_CLAIM within handleClaimWaitMs of the identity's last (rule
/// version 8).
pub const HANDLE_CLAIM_WAIT: u16 = 0x2131;
/// HANDLE_CLAIM by an identity whose seasoned wallets hold less than
/// handleMinTdh TDH (rule version 8).
pub const HANDLE_TDH_LOW: u16 = 0x2132;
/// Ordinary HANDLE_CLAIM below the required on-chain level (Rule 21).
pub const HANDLE_LEVEL_LOW: u16 = 0x2133;
pub const SKIP_RANGE: u16 = 0x2201;
pub const KEY_NOT_ACTIVE: u16 = 0x2202;
pub const KEY_RESERVED: u16 = 0x2203;
pub const KEY_ALREADY_ENROLLED: u16 = 0x2204;
// CHAIN-SPEC 1.9: shared accounts.
pub const MEMBER_UNPROVEN: u16 = 0x2206;
pub const TOO_MANY_PROPOSALS: u16 = 0x2207;
pub const PROPOSAL_CLOSED: u16 = 0x2208;
pub const REP_NOT_SETTLED: u16 = 0x2209;
// CHAIN-SPEC 1.12: proposal mode.
pub const NOT_PROPOSAL_MODE: u16 = 0x220A;
pub const CREATOR_NOT_ELIGIBLE: u16 = 0x220B;
pub const PROPOSAL_APPROVAL_INVALID: u16 = 0x220C;
pub const RULE_NOT_MET: u16 = 0x220D;
/// A member of an identity's policy that is not a wallet bound to it
/// (CHAIN-SPEC 1.9).
pub const MEMBER_NOT_BOUND: u16 = 0x220E;
/// A weakening POLICY_SET while a RECOVERY is pending.
pub const RECOVERY_PENDING: u16 = 0x220F;
/// A node other than MEMBER, ALL, ANY and AT_LEAST in an identity's policy
/// (CHAIN-SPEC 1.9, the handler).
pub const POLICY_NOT_DIRECT: u16 = 0x2210;
/// A RECOVERY_START against a pending WEAKENING not yet due (CHAIN-SPEC
/// 1.9, the handler): the weakening comes into force or is cancelled
/// first. No detail.
pub const WEAKENING_PENDING: u16 = 0x2211;
/// An identity policy naming a wallet with its own policy, a first wallet
/// policy on a wallet that an identity policy names, or a joiner with a
/// policy (rule version 9, `wallet_rules`); and IDENTITY_EXIT's check 3, a
/// wallet the identity's policy or its pending change lists as a member
/// (rule version 10, `identity_extras`). The handler's.
pub const POLICY_ON_MEMBER: u16 = 0x2212;
/// Rule version 12's validator seat (`validator_seat`): a
/// VALIDATOR_SEAT_SET for a principal that is not a PERSON with a policy,
/// an AccountPolicy record. The handler's, field 0.
pub const SEAT_NEEDS_POLICY: u16 = 0x2213;
/// The network account (P61 "The network account and the Main Stage", rule
/// version 19, proposed): PROPOSAL_APPROVE opVersion 2's check 3, an
/// entry's signer words not strictly ascending, or two of its proofs by one
/// key. The handler's, field 2 and the entry.
pub const APPROVAL_SIGNERS: u16 = 0x2214;
/// Shared account rule changes by proposal (rule version 15, proposed):
/// the catalogue's APPROVAL_FORM, moved off 0x2212. PROPOSAL_EXECUTE at
/// opVersion 1 of a rule change, an opVersion 3 approval or execution of a
/// schemaVersion 1 record or of another pair, an opVersion 1 approval or
/// execution signed below proposalFormsFromRuleVersion (step 9), and an
/// unlisted pair at PROPOSAL_EXECUTE opVersion 3 (step 6). Step 6's and
/// step 9's are inadmissible, the handler's charged, so the code alone
/// cannot say (`is_inadmissible`).
pub const APPROVAL_FORM: u16 = 0x2215;
/// The network account (rule version 19, proposed): a roster entry of
/// another owner, or of a second roster account, among PROPOSAL_CREATE
/// opVersion 2's `creatorIndices` (field 6), and an approval entry's index
/// of another account's key (check 4, field 2 and the entry). The
/// handler's.
pub const APPROVAL_NOT_OWN: u16 = 0x2216;
/// A member approval signed with a key another member's counting approval
/// holds (rule version 15, proposed): step 9's, at the entry.
pub const KEY_IN_USE: u16 = 0x2217;
/// A key wallet's POLICY_SET or RECOVERY_START whose policy has a class
/// rule that no list with a key in it can meet (rule version 19,
/// `wallet_delegates::check_wallet_rules`). A handler's failure, charged:
/// field 3 and the position in `nodes` of that rule's root node, counted
/// from 1.
pub const RULE_NEEDS_KEY: u16 = 0x2218;
// Messaging devices (P61 "Messaging devices and records", rule version 18,
// proposed): the first three of P58's reserved 0x2230-0x223F (0x2233 on
// stay reserved for later device operations). Each a handler's failure,
// charged.
/// MLS_DEVICE_SET: `expiresAt` after the key's grant's.
pub const DEVICE_OUTLIVES_KEY: u16 = 0x2230;
/// MLS_DEVICE_SET: `expiresAt` more than 90 days after the block's time.
pub const DEVICE_LIFETIME: u16 = 0x2231;
/// MLS_DEVICE_SET by a session key: `mlsSigKey` or `suites` changes, which
/// only a wallet sets.
pub const DEVICE_WALLET_FIELD: u16 = 0x2232;
pub const SESSION_KEY_LIMIT: u16 = 0x2301;
pub const GRANT_LIMIT: u16 = 0x2302;
pub const GRANT_NOT_OFFERED: u16 = 0x2303;
pub const GRANT_NOT_LIVE: u16 = 0x2304;
pub const CUTOFF_NOT_ALLOWED: u16 = 0x2305;
// Keep the original capability name. P40 §4.3 reserves this number
// within the assigned 0x2301–0x2306 range. No new result may take it.
pub const GRANT_DELAY_REQUIRED: u16 = 0x2306;
pub const GROUP_NOT_FOUND: u16 = 0x2401;
pub const ROLE_EXCEEDS_ISSUER: u16 = 0x2402;
pub const WAVE_CLOSED: u16 = 0x2501;
pub const CAP_LOWERED: u16 = 0x2502;
pub const DESIGNATED: u16 = 0x2503;
pub const SUBJECT_NOT_IN_WAVE: u16 = 0x2504;
pub const DECISION_LIMIT: u16 = 0x2505;
pub const DECISIONS_LIVE: u16 = 0x2506;
/// A row-7 operation, or RATING_SET with a WAVE target, before the waves
/// import has completed (P61 1.15): step 9's, right after 0x210D,
/// inadmissible and free. Detail 0.
pub const WAVES_IMPORT_RUNNING: u16 = 0x2507;
/// An operation that names a CLOSED curation (P61 "Curation", proposed):
/// CURATION_REPLACE's, CURATION_CLOSE's and CURATION_ENTRY_SET's check 2,
/// a handler's failure, charged. Field 1.
pub const CURATION_CLOSED: u16 = 0x2508;
// P61 "Private groups": the first eighteen of P58's
// 0x2510-0x252F (0x2522 on stay reserved for later group operations).
/// No PrivateGroup record for g: header field 2 at the key-epoch envelope's
/// step 8; body field 1 in a wallet operation's checks.
pub const PRIVATE_GROUP_ABSENT: u16 = 0x2510;
/// The group is RESTARTED: header field 2 in the envelope, body field 1 in
/// a check.
pub const PRIVATE_GROUP_RESTARTED: u16 = 0x2511;
/// PRIVATE_GROUP_CREATE on a wave that has a group.
pub const WAVE_HAS_GROUP: u16 = 0x2512;
/// The body's g or n is not the principal or the nonce (the epoch key's
/// form); n is not the epoch (the joiner form).
pub const EPOCH_MISMATCH: u16 = 0x2513;
/// `refSlot` not below the block's slot, older than REF_MAX_AGE, or below
/// epoch n's.
pub const REF_SLOT_STALE: u16 = 0x2514;
/// The tumbling window holds 12 commits. No detail.
pub const COMMIT_WINDOW_FULL: u16 = 0x2515;
/// A proposal's `index` is not epoch n's proposal count, or not below 8.
pub const PROPOSAL_INDEX: u16 = 0x2516;
/// A repair's record m or m + 1 absent, or m + 1 not PENDING or FINAL.
pub const REPAIR_TARGET: u16 = 0x2517;
/// p fails the repair rule.
pub const REPAIR_NOT_ALLOWED: u16 = 0x2518;
/// p's hourly repair or join mark, or the restart rate. No detail.
pub const GROUP_RATE: u16 = 0x2519;
/// A joiner while a repairer holds the key; a repair at the current epoch
/// with no repairer, or before `exclusiveUntilMs`.
pub const KEY_SOURCE: u16 = 0x251A;
/// The key-epoch envelope's day cap, or its half for a proposal. No
/// detail; only ever inadmissible.
pub const GROUP_DAY_CAP: u16 = 0x251B;
/// The group's payer is not an ACTIVE principal, or `payerWallet` is no
/// longer its wallet. No detail; only ever inadmissible.
pub const GROUP_PAYER_INACTIVE: u16 = 0x251C;
/// The group's `capAsset` is not the currency in force. No detail; only
/// ever inadmissible.
pub const GROUP_CAP_ASSET: u16 = 0x251D;
/// A joiner's group is not RULE and PUBLIC.
pub const GROUP_NOT_PUBLIC: u16 = 0x251E;
/// A joiner's wave has a zero read group, or p is not in it.
pub const JOINER_NOT_READER: u16 = 0x251F;
/// A repair's m above the epoch, or more than 24 below it.
pub const REWIND_TOO_DEEP: u16 = 0x2520;
/// The key-epoch envelope at or after the payer's `payUntilMs`. No detail;
/// only ever inadmissible.
pub const GROUP_PAY_ENDED: u16 = 0x2521;
pub const RESULT_PENDING: u16 = 0x2601;
pub const VOTING_CLOSED: u16 = 0x2602;
pub const OVER_CREDIT: u16 = 0x2603;
pub const NEGATIVE_FORBIDDEN: u16 = 0x2604;
pub const ENTRY_LIMIT: u16 = 0x2605;
pub const DECISION_NOT_OPEN: u16 = 0x2606;
pub const DECISION_NOT_DRAFT: u16 = 0x2607;
pub const PARTICIPATION_CLOSED: u16 = 0x2608;
pub const ENTRY_NOT_ACTIVE: u16 = 0x2609;
pub const NOT_ELIGIBLE: u16 = 0x260A;
pub const OVER_CAP: u16 = 0x260B;
pub const VOTE_OUT_OF_RANGE: u16 = 0x260C;
pub const VOTE_LIMIT: u16 = 0x260D;
pub const BUDGET_SCOPE_MISMATCH: u16 = 0x260E;
pub const SCHEDULE_IN_PAST: u16 = 0x260F;
pub const PAUSE_IN_PAST: u16 = 0x2610;
pub const PAUSE_ENDED: u16 = 0x2611;
pub const PAUSE_START_IMMUTABLE: u16 = 0x2612;
pub const PAUSE_LIMIT: u16 = 0x2613;
pub const CREDIT_STALE: u16 = 0x2614;
pub const ACTIVE_ENTRY_LIMIT: u16 = 0x2615;
pub const ENTRY_NOT_IN_DECISION: u16 = 0x2616;
// P61 1.16 (rule version 7): polls, the count's request and a reduction
// under way.
pub const POLL_CLOSED: u16 = 0x2617;
pub const POLL_CHOICES: u16 = 0x2618;
pub const POLL_NOT_ELIGIBLE: u16 = 0x2619;
pub const POLL_LIMIT: u16 = 0x261A;
pub const RESULT_NOT_DUE: u16 = 0x261B;
/// VOTE_SET or VOTE_RELEASE while a reduction of the voter's votes in the
/// decision is under way (P61 1.16). Detail 0.
pub const VOTES_REDUCING: u16 = 0x261C;
/// SUBMISSION_EDIT after its entry's edit window, 15 minutes of block
/// time from the entry's first submission (rule version 17, P61
/// "Submission edits: rule version 17"). Field 1.
pub const EDIT_WINDOW_CLOSED: u16 = 0x261E;
pub const SELF_RATING: u16 = 0x2701;
pub const OVER_RATING_BUDGET: u16 = 0x2702;
pub const CATEGORY_NOT_FOUND: u16 = 0x2703;
pub const RATING_LIMIT: u16 = 0x2704;
/// A rating while its rater's reduction runs (CHAIN-SPEC 5.5).
pub const REDUCTION_UNDER_WAY: u16 = 0x2705;
// P65 (the pTDH row): proxy TDH, in block 0x2801-0x283F.
/// A grant passes a decision's cap, over Td (P65 section 4).
pub const PTDH_CAP: u16 = 0x2801;
/// No such grant.
pub const PTDH_GRANT_ABSENT: u16 = 0x2802;
/// PTDH_RATE's actor is not the grant's grantee.
pub const PTDH_NOT_GRANTEE: u16 = 0x2803;
/// A rating outside the grant's scope.
pub const PTDH_OUT_OF_SCOPE: u16 = 0x2804;
/// The grant's end day has come (PTDH_RATE, PTDH_END_SET).
pub const PTDH_LAPSED: u16 = 0x2805;
/// A rating past what the grant carries.
pub const PTDH_GRANT_USED: u16 = 0x2806;
/// The grant has ended.
pub const PTDH_NOT_LIVE: u16 = 0x2807;
/// The signer is neither the grant's grantor nor its grantee, or a grantee
/// lengthens it.
pub const PTDH_NOT_PARTY: u16 = 0x2808;
/// A named decision, wave or category is absent or closed, or a wave in
/// `repWaves` is absent.
pub const PTDH_SCOPE_TARGET: u16 = 0x2809;
/// A scope names a wave and one of that wave's decisions.
pub const PTDH_SCOPE_OVERLAP: u16 = 0x280A;
/// Grants or narrow keys past `maxGrantsPerGrantor` or `maxNarrowScopes`.
pub const PTDH_TOO_MANY: u16 = 0x280B;
/// An end day before N + 2 on a new grant, or before N + 1 on PTDH_END_SET.
pub const PTDH_END_DAY: u16 = 0x280C;
/// A grant to the grantor or a wallet bound to it.
pub const PTDH_SELF_GRANT: u16 = 0x280D;
/// A grantee identity that is absent, a SHARED account (not kind 1), or
/// neither ACTIVE nor HELD.
pub const PTDH_GRANTEE_KIND: u16 = 0x280E;
/// A grant while the grant scan cuts the grantor's grants.
pub const PTDH_REDUCTION_UNDER_WAY: u16 = 0x280F;
/// A rating the grantor or another grantee set.
pub const PTDH_RATING_NOT_OURS: u16 = 0x2810;
/// Step 9's, inadmissible and free, detail 0: a grant that carries votes
/// or wave REP before the waves row is in force and its import has
/// completed, or a PTDH_RATE of a wave before that import has completed.
pub const PTDH_VOTES_NOT_OPEN: u16 = 0x2811;
/// A grant passes the REP cap, over C.
pub const PTDH_CAP_REP: u16 = 0x2812;
/// A grant passes the NIC cap, over C.
pub const PTDH_CAP_NIC: u16 = 0x2813;
/// A grant passes the wave REP cap, over C.
pub const PTDH_CAP_WAVE_REP: u16 = 0x2814;
pub const SELF_TRANSFER: u16 = 0x2901;
// CHAIN-SPEC 1.10 and 1.11.
pub const PENDING_LIMIT: u16 = 0x2902;
pub const NOT_PENDING_RECIPIENT: u16 = 0x2903;
pub const PAYOUT_CYCLE: u16 = 0x2904;
pub const PAYOUT_KEY_NOT_OWN: u16 = 0x2905;
pub const PENDING_TOO_SMALL: u16 = 0x2906;
/// AWARD_CLAIM's credits past its `maxCredits` (CHAIN-SPEC 1.13): step 9's,
/// inadmissible.
pub const CLAIM_CREDITS_EXCEEDED: u16 = 0x2907;
/// Rule version 12 (catalogue F.0 rule X): a BALANCE_TRANSFER of an asset
/// created before the switch to $6529, a test asset, from the switch on.
pub const SPEND_ALLOWANCE_EXPIRED: u16 = 0x2908;
pub const SPEND_ALLOWANCE_EXCEEDED: u16 = 0x2909;
pub const SPEND_ALLOWANCE_EXTENDED: u16 = 0x290B;
pub const SPEND_ALLOWANCE_LIMIT: u16 = 0x290C;
pub const TEST_ASSET_TRANSFER: u16 = 0x290D;
/// A BALANCE_TRANSFER signed for a rule version below heldFromRuleVersion
/// whose credit would now be held (P61 "Held transfers from addresses",
/// 1.5's exception): step 9's, inadmissible. The wallet signs it again.
/// Proposed with rule version 11.
pub const SIGNED_BEFORE_HOLD: u16 = 0x290E;
pub const ALLOWANCE_NOT_LIVE: u16 = 0x2A01;
// P61 "Escrow: rule version 11": its handlers' failures, each charged,
// detail 0 but OVERBOOKED's, which names the amount's field.
/// The escrow is RELEASED, REFUNDED or CANCELLED.
pub const ESCROW_TERMINAL: u16 = 0x2B01;
/// ESCROW_FUND past the target.
pub const OVERBOOKED: u16 = 0x2B02;
/// ESCROW_RELEASE of an escrow not yet ACTIVE.
pub const ESCROW_NOT_FUNDED: u16 = 0x2B03;
/// ESCROW_REFUND with no refund due.
pub const ESCROW_NOT_DUE: u16 = 0x2B04;
/// A prize's release with its result time not final and DECIDED.
pub const ESCROW_CONDITION_UNMET: u16 = 0x2B05;
/// ESCROW_FUND, ESCROW_CANCEL or a CONTROLLED release at or after the
/// deadline.
pub const ESCROW_PAST_DEADLINE: u16 = 0x2B06;
/// An escrow whose asset is no longer the currency (3.6).
pub const ESCROW_ASSET_RETIRED: u16 = 0x2B07;
pub const NOT_IN_ROSTER: u16 = 0x2C01;
pub const NOT_CONFLICTING: u16 = 0x2C02;
pub const FAULT_RECORDED: u16 = 0x2C03;
pub const EVIDENCE_TOO_OLD: u16 = 0x2C04;
// CHAIN-SPEC section 8: what makes a block invalid in
// its VOTES section and its header's proposer (8.2, 8.3), its AUTH section
// (8.1) and its FAULTS section (8.5). The checks that give them are
// chain-exec's; `consensus` holds their pure parts.
pub const VOTE_WINDOW: u16 = 0x2C05;
pub const VOTE_CHECKPOINTS: u16 = 0x2C06;
pub const VOTE_ROSTER: u16 = 0x2C07;
pub const VOTE_COUNTS: u16 = 0x2C08;
pub const VOTE_REPEATED: u16 = 0x2C09;
pub const VOTE_SIGNATURE: u16 = 0x2C0A;
pub const NOT_PROPOSER: u16 = 0x2C0B;
/// A block whose `randaoReveal`, header field 7, is not its proposer's
/// signature over its epoch's digest (2.8 step 2, 8.2).
pub const RANDAO_REVEAL: u16 = 0x2C0C;
pub const AUTH_KIND: u16 = 0x2C10;
pub const AUTH_KEYS: u16 = 0x2C11;
pub const AUTH_POP: u16 = 0x2C12;
pub const AUTH_ACCOUNT: u16 = 0x2C13;
pub const AUTH_VERSION: u16 = 0x2C14;
pub const AUTH_DAY: u16 = 0x2C15;
pub const AUTH_NO_TDH: u16 = 0x2C16;
pub const KEY_NAMED: u16 = 0x2C17;
pub const KEY_CHANGED: u16 = 0x2C18;
pub const AUTH_GRANT_SEEN: u16 = 0x2C19;
pub const KEY_BARRED: u16 = 0x2C1A;
/// An AUTH item whose account would join a candidate list already at
/// `maxCandidates` (8.1's check 12; `Rules::max_candidates`).
pub const AUTH_LIST_FULL: u16 = 0x2C1B;
/// Rule version 2's join rules (8.1, the draft rules lines 50215-50391 at
/// the reference, Appendix B line 55786): a kind 2 for an account
/// whose source is CHAIN (field 1); a kind 3 for another day than the
/// block's (field 3), whose key is not the account's NAMED key or whose
/// signature fails (field 2, field 4), or for an account still listed or
/// with no counted vote since its last authorization or rejoin (field 1).
/// Nothing gives them before AUTH kinds 2 and 3 land.
pub const AUTH_GRANT_CLOSED: u16 = 0x2C1C;
pub const REJOIN_DAY: u16 = 0x2C1D;
pub const REJOIN_KEY: u16 = 0x2C1E;
pub const REJOIN_NOT_DUE: u16 = 0x2C1F;
pub const FAULT_KIND: u16 = 0x2C20;
pub const PROPOSAL_FORM: u16 = 0x2C21;
pub const PROPOSAL_SIGNATURE: u16 = 0x2C22;
/// 8.5's staged evidence: a staging item or a staged
/// description out of form, a staged record with those bytes or that key
/// already live, a staged description whose parts are not all held, and a
/// second staged kind-1 item in a block.
pub const STAGED_FORM: u16 = 0x2C23;
pub const STAGED_HELD: u16 = 0x2C24;
pub const DESC_INCOMPLETE: u16 = 0x2C25;
pub const STAGED_LIMIT: u16 = 0x2C26;
/// A node's genesis files (8.1, the draft rules lines
/// 48796-48811, Appendix B line 55788): the roster file missing (field 1),
/// the files not this chain's genesis, against the release's pinned root
/// or state's genesisMix (field 2), or a roster file with no account
/// (field 3). The node does not start.
pub const GENESIS_FILES: u16 = 0x2C27;
/// Check 7's bound from rule version 2 on (8.1,
/// the draft rules): a kind 1 or kind 2 naming keys or a
/// limited key whose `refBlockNumber` is above the newest applied TDH
/// day's cutoff block plus 14,400 (field 4, a kind 2's field 3).
pub const AUTH_REF_BLOCK: u16 = 0x2C28;
/// Rule version 12 (P61 "Identity validator seat: rule version
/// 12"): check 6 refuses a kind 1 or kind 3 whose wallet's own key is out
/// of the wallet's rules, a HELPER or no member (field 1).
pub const AUTH_KEY_FENCED: u16 = 0x2C29;
/// Rule version 19 (P61 "A contract wallet's delegate: rule version 19",
/// "A top to an item's step", proposed): check 7's top, an AUTH item's
/// `authVersion` more than `consensus::AUTH_VERSION_TOP` above its
/// account's. The refusal names the `authVersion` field, 3 in kinds 1 and
/// 5 and 2 in kinds 2 and 6 (`consensus::check_auth_version_under`, whose
/// caller moves it).
pub const AUTH_VERSION_FAR: u16 = 0x2C2A;
/// The outbox (P61 1.25, "Outbox", rule version 18, proposed): the outbox
/// holds 2^32 - 1 entries.
pub const OUTBOX_FULL: u16 = 0x2D01;
/// The register's line is 0 or not LIVE.
pub const REGISTER_NOT_LIVE: u16 = 0x2D08;
/// An action whose step-6 rules that read a schedule value fail at its
/// execution (the catalogue's N3.9, "the action when it runs"; rule version
/// 15, proposed): the handler's, no detail, the proposal left OPEN.
pub const ACTION_OUT_OF_BOUNDS: u16 = 0x2D09;
/// The network account (rule version 19, proposed): MAIN_STAGE_SET naming
/// the decision that is the Main Stage already. The action's, at
/// PROPOSAL_EXECUTE, no detail, the proposal left OPEN.
pub const DESIGNATION_SAME: u16 = 0x2D0C;
/// The decision export and the delivery jobs (P61 1.31, "Decision export
/// and delivery jobs", "Codes", rule version 18, proposed; after the
/// catalogue's 0x2D0D): the occurrence's settings name no export (detail
/// 1; details 2 and 3 are never used, since the export fits its notice
/// and window to the keys in force).
pub const EXPORT_NOT_SET: u16 = 0x2D0E;
/// The Result is not FINAL, DECIDED and NATIVE.
pub const RESULT_NOT_EXPORTABLE: u16 = 0x2D0F;
/// The result's export is EXECUTED, or PENDING and its entry still
/// pending.
pub const RESULT_EXPORTED: u16 = 0x2D10;
/// The wallet already has a job on the entry.
pub const JOB_EXISTS: u16 = 0x2D11;
/// Four jobs, none below this one's maxAmount.
pub const JOBS_FULL: u16 = 0x2D12;
/// A claim of a job that is not EARNED, is past claimEndMs or holds
/// $fake6529 after the switch; a settle of a job that is not OPEN.
pub const JOB_STATE: u16 = 0x2D13;
/// The claim's wallet is not the job's relayer.
pub const NOT_RELAYER: u16 = 0x2D14;
/// The relayer's address is in no identity.
pub const RELAYER_NOT_BOUND: u16 = 0x2D15;
/// The settle finds the job's entry still pending.
pub const ENTRY_PENDING: u16 = 0x2D16;
/// A job on an entry past its deadline, or on a held one.
pub const ENTRY_CLOSED: u16 = 0x2D17;
/// Rule version 13 (P61 "Reading Ethereum by proof", requested): a header
/// stamped at or after ethKnownUntil, whose format the rule version does
/// not know.
pub const ETH_FORMAT_UNKNOWN: u16 = 0x2D40;
/// The listed contracts (P61 1.24, rule version 18, proposed): 0x0D02's
/// line is absent, another account's, DRAINED, or LISTED with other code.
pub const ETH_LINE_STATE: u16 = 0x2D41;
pub const RULE_VERSION_ORDER: u16 = 0x2E01;
pub const LEAD_TIME: u16 = 0x2E02;
pub const ALREADY_SCHEDULED: u16 = 0x2E03;
pub const APPROVAL_INVALID: u16 = 0x2E04;
pub const CANCEL_TOO_LATE: u16 = 0x2E05;
// P61 1.17 originally named three of the AI results. The model list
// (part A, rule version 12) adds none. Part D uses 0x3005 below.
/// SERVING_GRANT: a listed key another provider's ServingKeyOwner names
/// (check 5, field 3), proofs that are not one for each new key (check 6,
/// field 4) or one that fails (check 7, field 4, the item). From rule
/// version 15 also CHANNEL_OPEN's provider with no serving key (check 5,
/// field 1).
pub const SERVING_KEY: u16 = 0x3008;
// 6529 AI's paid channels (P61 "6529 AI's paid channels: rule version
// 15", proposed), each a handler's, charged: CHANNEL_OPEN's end date
// outside the lifetimes the keys allow (field 3); a claim or a close at or
// after the channel's settleAt (field 1); a voucher's or a close's
// signature that doesn't verify, or one side's empty signature where the
// other side sends (fields 7, 3 and 4); a voucher's total above
// `deposited`, or a close's outside `paid` to `deposited` (field 2); a
// voucher whose `issuedAt` is after the block's time (field 6); a provider
// whose `offers` has no INFERENCE (field 1); a voucher key that is the
// provider's own (field 5).
pub const PROVIDER_UNDERBONDED: u16 = 0x3011;
pub const PROVIDER_EXITING: u16 = 0x3013;
pub const DEPOSIT_BOUNDS: u16 = 0x3015;
pub const BAD_EXPIRY: u16 = 0x3016;
pub const VOUCHER_KEYS: u16 = 0x3017;
pub const CHANNEL_STATE: u16 = 0x3021;
pub const BAD_VOUCHER_SIG: u16 = 0x3022;
pub const OVER_DEPOSIT: u16 = 0x3023;
pub const KEY_REMOVED: u16 = 0x3025;
pub const PAYER_CAP: u16 = 0x3026;
pub const VOUCHER_EARLY: u16 = 0x3027;
pub const OFFER_NOT_MADE: u16 = 0x3028;
pub const PAY_KEY_OF_PROVIDER: u16 = 0x3029;
/// SERVING_GRANT: a ChainServingGrant signature that recovers to no address
/// or to another than `account` (check 4, field 5).
pub const BAD_PATH_OR_SIG: u16 = 0x3043;
/// PROVIDER_UPDATE: `pause` 1 on a PAUSED record or 2 on an ACTIVE one
/// (check 3, field 6).
pub const WITHDRAW_PENDING: u16 = 0x3052;
pub const DEPOSIT_STATE: u16 = 0x3056;
pub const TICKET_LOSES: u16 = 0x3057;
pub const TICKET_USED: u16 = 0x3058;
pub const TICKET_EXPIRED: u16 = 0x305A;
pub const STATUS: u16 = 0x305C;
// Founder-run champions (P61 "Founder-run champions: rule version 17",
// proposed), in the champions' block. Step 9's, inadmissible and free: the
// champion is frozen at the block's time, or its live score is below zero;
// the founder has paused it; the day's `outToday` and `maxFee` pass
// `dailyOutCap` (header field 13); a champion's wallet signs as a
// co-signer or a fee mode 2 sponsor (CHAMPION_SIGNER, its signature item).
// Handlers', charged: the consent doesn't recover to the champion's one
// wallet (CHAMPION_CREATE, field 4); what the handler moves out of the
// champion's wallet and leftover passes the cap (DAILY_OUT, no detail); a
// store's root within STORE_GAP_MS of its last (field 1); a version that is
// not the last plus 1, or a first root's that is not 1 (field 3); flags
// that differ from the store's first root's (field 2); CHAMPION_UPDATE
// from someone not the champion's founder (field 1); an identity with
// other than one wallet made a champion (field 1), and from rule version 17
// an IDENTITY_JOIN into a champion or an IDENTITY_MERGE of one
// (CHAMPION_WALLET); a wallet or identity under a policy made a champion
// (CONSENT, field 1); IDENTITY_MERGE of a founder as the identity merged
// away (FOUNDER_MERGE, field 1); an identity made a champion that took
// another in or that a merge runs into (CHAMPION_MERGED, field 1).
pub const CHAMPION_FROZEN: u16 = 0x3140;
pub const CONSENT: u16 = 0x3143;
pub const DAILY_OUT: u16 = 0x3144;
pub const STORE_GAP: u16 = 0x314A;
pub const STORE_VERSION: u16 = 0x314B;
pub const STORE_FLAG: u16 = 0x314C;
pub const CHAMPION_PAUSED: u16 = 0x3150;
pub const NOT_FOUNDER: u16 = 0x3151;
pub const CHAMPION_SIGNER: u16 = 0x3152;
pub const CHAMPION_WALLET: u16 = 0x3153;
pub const FOUNDER_MERGE: u16 = 0x3154;
pub const CHAMPION_MERGED: u16 = 0x3155;
// Champion key creation on the chain (P61 "Champion key creation on the
// chain: rule version 18", proposed), after the champions' in their
// block. CHAMPION_RELEASE's handler's, charged: a champion released
// already (field 1).
pub const CHAMPION_RELEASED: u16 = 0x3156;
// The term key's grant, CAPABILITY_GRANT's handler at a champion's
// key-type-2 key (rule version 18), charged: the champion not released
// (header field 2); the start's term closed, or its key stored already
// (field 9, `notBefore`). Step 9's one-key rule gives the same two, free:
// a key-type-2 key signing at a champion not released, or not the key of
// the block's term or of the term before while that term has none (header
// field 4, `keyId`: the draft rules lines 44168-44175 and 44281-44283 at
// draft A).
pub const NOT_RELEASED: u16 = 0x3157;
pub const TERM_CLOSED: u16 = 0x3158;
// CHAMPION_LIST's handler (rule version 18), charged: `senderDay` not the
// block's cycle day, whose Roster record names the sender (LIST_SENDER,
// field 9); `senderIndex` not below that roster's `keys`, or its entry not
// active or not the signer's account (LIST_SENDER, field 10); a roster key
// that sent a list of the champion in the block's window and day already
// (LIST_SENT, field 10).
pub const LIST_SENDER: u16 = 0x3159;
pub const LIST_SENT: u16 = 0x315A;
// Step 9's item 5 (rule version 18), inadmissible: a key-type-2
// CAPABILITY_GRANT at a champion whose header `ruleVersion` is below 18
// (header field 1: the draft rules lines 44236-44240 and 44281-44283 at
// draft A).
pub const SIGNED_BEFORE_KEYS: u16 = 0x315B;
/// The bridge (P61 1.26, "Bridge", rule version 18, proposed): a lock on a
/// line that is not ACTIVE or whose asset is not the currency in force; a
/// burn on a CHANGED line.
pub const LINE_CLOSED: u16 = 0x3301;
/// The lock would pass the line's cap.
pub const BRIDGE_CAP: u16 = 0x3302;
/// The amount is below `minNow`.
pub const BELOW_MINIMUM: u16 = 0x3303;
/// A lock on an ESCROWED line, a burn on a LOCKED one.
pub const WRONG_LINE_KIND: u16 = 0x3304;
/// A refund whose entry is still pending.
pub const NOT_EXPIRED: u16 = 0x3305;
/// A lock while the gateway's line is not LIVE.
pub const CONTRACT_NOT_LIVE: u16 = 0x3307;
// Rule version 12's created assets (catalogue F.1, F.7), handler codes:
// the asset's kind does not allow the operation; issuance past the cap; an
// asset created before the switch to $6529 (rule X).
pub const ASSET_KIND: u16 = 0x3401;
pub const SUPPLY_CAP: u16 = 0x3402;
pub const TEST_ASSET: u16 = 0x340E;
// Rule version 12's 6529 NFT (catalogue NF1, F.7), handler codes: the
// collection takes no new works; the holding is short; the recipient is the
// sender; the work is not OPEN (or not a DRAFT); the work or its collection
// was born in a retired currency; the signer does not hold the power, or it
// is not in force; the collection bans a power the work lists; the class is
// closed; a signed amount differs from the class's terms; the unit is not
// of the kind named, not held by the signer, or locked; a creator has
// sealed this content as an ORIGINAL; the entries do not fit the class's
// rule, or the work has its ORIGINAL; an award is named where none
// authorizes the mint; a conservation floor item is unmet; the draft has
// expired. The held sends': a sender or a recipient is at its bound of open
// receipts; the receipt has expired; a split's address has never signed.
pub const COLLECTION_LOCKED: u16 = 0x3404;
pub const INSUFFICIENT_HOLDING: u16 = 0x3405;
pub const NFT_SELF_TRANSFER: u16 = 0x3408;
pub const WORK_NOT_OPEN: u16 = 0x3410;
pub const WORK_RETIRED: u16 = 0x3411;
pub const POWER_NOT_HELD: u16 = 0x3412;
pub const COVENANT_BANNED: u16 = 0x3413;
pub const CLASS_CLOSED: u16 = 0x3414;
pub const PRICE_MISMATCH: u16 = 0x3417;
pub const UNIT_STATE: u16 = 0x341A;
pub const RECEIPT_LIMIT: u16 = 0x341B;
pub const ORIGINAL_USED: u16 = 0x341C;
pub const CLASS_RULE: u16 = 0x341D;
pub const MINT_NOT_AUTHORIZED: u16 = 0x341E;
pub const FLOOR_UNMET: u16 = 0x3422;
pub const RECEIPT_EXPIRED: u16 = 0x3423;
pub const DRAFT_EXPIRED: u16 = 0x3424;
pub const SPLIT_UNSIGNED: u16 = 0x3425;
// Rule version 14's 6529 NFT market (catalogue NF2.9, and the held fill of
// the clearing step), handler codes: a wallet would buy from or sell into
// itself; the order is not priced in the currency in force; a fill asks for
// more units than the order has left; the order has not started; the order
// names another taker; the fill's limit does not cover the price now; the
// signer already holds a fill of this item in this block.
pub const SELF_FILL: u16 = 0x3407;
pub const ORDER_CURRENCY: u16 = 0x3409;
pub const ORDER_QUANTITY: u16 = 0x340A;
pub const ORDER_DEAD: u16 = 0x3430;
pub const ORDER_NOT_STARTED: u16 = 0x3432;
pub const ORDER_PRIVATE: u16 = 0x3433;
pub const FILL_LIMIT: u16 = 0x3435;
pub const BATCH_EMPTY: u16 = 0x3436;
pub const FILL_HELD: u16 = 0x3449;
// Rule version 18's content changes (`content`; P61's "6529 NFT content
// changes: rule version 18", its numbers,
// the draft rules), handler codes, proposed: the act a
// cancel names is not pending; a cancel is signed by the wallet that sent
// the act; the work's mode in force does not admit the operation; the last
// offer's gap has not passed; the version is not above the one shown or is
// past the latest offered.
pub const ACT_NOT_PENDING: u16 = 0x341F;
pub const CANCEL_SAME_WALLET: u16 = 0x3420;
pub const MODE_RULE: u16 = 0x3450;
pub const OFFER_EARLY: u16 = 0x3451;
pub const VERSION_RANGE: u16 = 0x3452;
pub const MACHINE_RULE: u16 = 0x3453;
pub const STATE_MISMATCH: u16 = 0x3454;
pub const TRIGGER_UNMET: u16 = 0x3455;
pub const DRAFT_ORDER: u16 = 0x3456;
pub const BLOB_PROOF: u16 = 0x3457;
pub const BLOB_RETIRED: u16 = 0x3458;
pub const BLOB_INCOMPLETE: u16 = 0x3459;
pub const SCRIPT_RULE: u16 = 0x345A;
pub const SEED_PENDING: u16 = 0x345D;
pub const ENDOW_DRAWER: u16 = 0x3461;
pub const ENDOW_BOUND: u16 = 0x3462;
pub const ATTEST_DUPLICATE: u16 = 0x3463;
pub const ATTEST_LIST_FULL: u16 = 0x3464;
pub const ATTEST_SLOT: u16 = 0x3465;
pub const ATTEST_OUTRANKED: u16 = 0x3466;
pub const ATTEST_FIXED: u16 = 0x3467;
pub const ATTEST_LANE: u16 = 0x3468;
pub const CLAIM_NOT_ALLOWED: u16 = 0x3469;
pub const ATTEST_DEAD: u16 = 0x346A;
pub const RIGHT_NOT_GRANTABLE: u16 = 0x3470;
pub const RIGHT_TAKEN: u16 = 0x3471;
pub const NFT_GRANT_LIMIT: u16 = 0x3472;
pub const GRANT_FIXED: u16 = 0x3473;
pub const VOTE_ASSIGNED: u16 = 0x3476;
pub const TERM_RANGE: u16 = 0x3478;
pub const HASHLOCK_NOT_RECIPIENT: u16 = 0x2B08;
pub const HASHLOCK_CLOSED: u16 = 0x2B09;
pub const HASHLOCK_PREIMAGE: u16 = 0x2B0A;
pub const HASHLOCK_NOT_DUE: u16 = 0x2B0B;
pub const HASHLOCK_ASSET: u16 = 0x2B0C;
pub const STANDING_FIELD: u16 = 0x2B10;
pub const CONDITION_INVALID: u16 = 0x2B11;
pub const STORE_INVALID: u16 = 0x2B12;
pub const STANDING_LIMIT: u16 = 0x2B13;
pub const STANDING_STATE: u16 = 0x2B14;
pub const SEAT_TAKEN: u16 = 0x2B15;
pub const ALREADY_IN: u16 = 0x2B16;
pub const CONDITION_FALSE: u16 = 0x2B17;
pub const PROOF_INVALID: u16 = 0x2B18;
pub const NOT_DUE: u16 = 0x2B19;
pub const HOLDING_LAPSED: u16 = 0x2B1A;
pub const MOVE_TOO_SOON: u16 = 0x2B1D;
pub const ATTESTATION_INVALID: u16 = 0x2B1E;
pub const VERSION_MISMATCH: u16 = 0x2B20;
pub const SERVING_REQUIRED: u16 = 0x2B21;
pub const NOT_PARTICIPANT: u16 = 0x2B22;
pub const STORE_CLOSED: u16 = 0x2B28;
pub const NOT_SETTLED: u16 = 0x2B29;
pub const STANDING_ASSET_RETIRED: u16 = 0x2B2A;
pub const SEAT_FREE: u16 = 0x2B2B;
pub const REVEAL_BUDGET: u16 = 0x2B2C;
pub const STORE_IN_USE: u16 = 0x2B2D;
pub const OFFER_NOT_READY: u16 = 0x3421;
pub const RESALE_NOT_LOWER: u16 = 0x343A;
pub const RESALE_SIGNERS: u16 = 0x343C;
pub const SALE_OPEN: u16 = 0x343D;
pub const HOLD_FIXED: u16 = 0x3475;
pub const VAULT_NOT_EMPTY: u16 = 0x3481;
pub const RECIPE_RULE: u16 = 0x3483;
pub const RECIPE_CLOSED: u16 = 0x3484;
pub const RECIPE_SAME_WORK: u16 = 0x3485;
pub const CITE_LICENSE: u16 = 0x3486;
pub const DERIVE_SHARE: u16 = 0x3487;
pub const BOUND_NO_HOLD: u16 = 0x348D;
pub const DRAFT_FIXED: u16 = 0x348E;
pub const SET_APPROVAL: u16 = 0x34B8;
pub const SET_SHAPE: u16 = 0x34B9;
pub const NO_TWIN: u16 = 0x34BA;
pub const SEAL_STATE: u16 = 0x34BB;
pub const CUSTODY_TERM: u16 = 0x34BC;
pub const SEAL_NOT_DUE: u16 = 0x34BE;
pub const SEAL_MISMATCH: u16 = 0x34BF;
// Rule version 19's pools (P61 "Pools"), handler codes: an asset no pool
// may hold; a result below the signed minimum; a reserve, deposit or output
// too small; a swap's input not in the pool; a pool opened before the
// switch to $6529; a second swap of one wallet in one pool in one block.
pub const ASSET_NOT_POOLABLE: u16 = 0x3501;
pub const SLIPPAGE: u16 = 0x3502;
pub const LIQUIDITY_TOO_LOW: u16 = 0x3503;
pub const ASSET_NOT_IN_POOL: u16 = 0x3504;
pub const TEST_POOL: u16 = 0x3505;
pub const SWAP_HELD: u16 = 0x3506;

// Additional assigned names in the rule version 20 catalogue. These
// constants also describe earlier results returned as numbers.

// Storage and follows.
pub const FOLLOW_MISMATCH: u16 = 0x2B23;
pub const LEAF_CHAIN: u16 = 0x2B24;
pub const LEAF_NOT_ROOTED: u16 = 0x2B25;
pub const LEAF_NOT_SIGNED: u16 = 0x2B26;
pub const LEAF_FROZEN: u16 = 0x2B2E;

// Outbox and export.
pub const OUTBOX_WINDOW: u16 = 0x2D02;
pub const LANE_SEQ: u16 = 0x2D03;
pub const VOID_TARGET: u16 = 0x2D04;
pub const NOTICE_TOO_SHORT: u16 = 0x2D05;
pub const REGISTER_ENDING: u16 = 0x2D0A;
pub const REGISTER_IN_USE: u16 = 0x2D0B;
pub const NO_END_DECIDED: u16 = 0x2D0D;

// AI service and proof checks.
pub const CID_FORM: u16 = 0x3003;
pub const MODEL_UNKNOWN: u16 = 0x3004;
pub const PROOF_KIND: u16 = 0x3005;
pub const BOND_LOW: u16 = 0x3009;
pub const WRONG_ASSET: u16 = 0x3014;
pub const INSUFFICIENT: u16 = 0x3019;
pub const WINDOW_OPEN: u16 = 0x3031;
pub const WINDOW_CLOSED: u16 = 0x3032;
pub const ANCHOR_EXISTS: u16 = 0x3035;
pub const REQUEST_EXISTS: u16 = 0x3036;
pub const DEADLINE_PASSED: u16 = 0x3041;
pub const AUDIT_EXISTS: u16 = 0x3044;
pub const ROUND_STATE: u16 = 0x3045;
pub const QUORUM: u16 = 0x3046;
pub const CHALLENGE_LATE: u16 = 0x3048;
pub const NOT_PROVABLE: u16 = 0x3049;
pub const NOT_EQUIVOCATION: u16 = 0x304B;
pub const FAULT_EXISTS: u16 = 0x304C;
pub const COMMITMENT_STATE: u16 = 0x304D;
pub const AUDITOR_REP: u16 = 0x304E;
pub const COMMIT_INDEX: u16 = 0x304F;
pub const TOO_FEW_AUDITORS: u16 = 0x3050;
pub const TOO_MANY_PENDING: u16 = 0x3051;

// Champion decisions.
pub const NOT_DAEMON: u16 = 0x3101;
pub const FOUNDER_SIGNATURE: u16 = 0x3102;
pub const SETTINGS: u16 = 0x3103;
pub const CHARTER_HASH: u16 = 0x3104;
pub const PROTECTED_FIELD: u16 = 0x3105;
pub const CONSTITUTION_BAR: u16 = 0x3107;
pub const CHAMPION_TERM_FROZEN: u16 = 0x3108;
pub const DORMANT: u16 = 0x3109;
pub const RECUSAL: u16 = 0x310A;
pub const NOT_DRAWN: u16 = 0x3111;
pub const COMMIT_MISSING: u16 = 0x3112;
pub const SCHEMA: u16 = 0x3114;
pub const KIND_LIMIT: u16 = 0x3115;
pub const DAILY_TOTAL: u16 = 0x3116;
pub const MEMORY_ROOT: u16 = 0x3117;
pub const CYCLE: u16 = 0x3118;
pub const POOL_TOO_SMALL: u16 = 0x3119;
pub const ATTESTATION: u16 = 0x311C;
pub const MANDATE: u16 = 0x311D;
pub const NOT_VOTER: u16 = 0x311F;
pub const VOTE_CLOSED: u16 = 0x3120;
pub const LIMITED_KEY: u16 = 0x3121;
pub const SELF_PAY: u16 = 0x3122;
pub const KIND_PAUSED: u16 = 0x3124;
pub const FREEZE_VOIDED: u16 = 0x3125;
pub const RECIPIENT: u16 = 0x3126;

// Bridge line changes.
pub const LINE_INVALID: u16 = 0x3306;
pub const MOVE_PENDING: u16 = 0x3308;
pub const NO_MOVE_WAITING: u16 = 0x3309;
pub const HANDOVER_PENDING: u16 = 0x330A;

// Created assets and NFT operations.
pub const ASSET_RECIPIENT_NOT_BOUND: u16 = 0x3403;
pub const MINT_WINDOW: u16 = 0x3415;
pub const MINT_BY_SALE: u16 = 0x3416;
pub const UNIT_BOUND: u16 = 0x3418;
pub const GIFT_NOT_ALLOWED: u16 = 0x3419;
pub const SALE_UNDER_GIFT: u16 = 0x3434;
pub const AUCTION_TIME: u16 = 0x3437;
pub const BID_TOO_LOW: u16 = 0x3438;
pub const SALE_HORIZON: u16 = 0x3439;
pub const MAKER_KEEP: u16 = 0x343E;
pub const SWAP_NOT_ALLOWED: u16 = 0x3440;
pub const SEALED_PHASE: u16 = 0x3441;
pub const SEALED_OPENING: u16 = 0x3442;
pub const SEALED_DEPOSIT: u16 = 0x3443;
pub const BID_EXISTS: u16 = 0x3444;
pub const NO_MATCH: u16 = 0x3445;
pub const BASIS_FLOOR: u16 = 0x3446;
pub const FILL_SHAPE: u16 = 0x3447;
pub const ANY_UNIT_FROZEN: u16 = 0x3448;
pub const SEED_TERMS: u16 = 0x345B;
pub const SEED_NOT_READY: u16 = 0x345C;
pub const HOLD_LIMIT: u16 = 0x3474;
pub const CHILD_GRANTED: u16 = 0x3477;
pub const BIND_GATE: u16 = 0x3479;
pub const BIND_CAP: u16 = 0x347A;
pub const CHILD_MUTABLE: u16 = 0x347B;
pub const BIND_MOVE: u16 = 0x347C;
pub const VAULT_FULL: u16 = 0x347D;
pub const VAULT_DEPTH: u16 = 0x347E;
pub const VAULT_ENTRY: u16 = 0x347F;
pub const NOT_VAULTABLE: u16 = 0x3480;
pub const SLOT_RULE: u16 = 0x3482;
pub const RELEASE_PENDING: u16 = 0x3488;
pub const CHILD_BOUND: u16 = 0x348B;
pub const GATE_OPEN: u16 = 0x348F;
pub const POT_CLOSED: u16 = 0x3490;
pub const POT_ASSET: u16 = 0x3491;
pub const POT_SMALL: u16 = 0x3492;
pub const POT_NO_HOLDERS: u16 = 0x3493;
pub const POT_INDEX_FULL: u16 = 0x3494;
pub const POT_EXPORT: u16 = 0x3496;
pub const LIEN_STATE: u16 = 0x3497;
pub const LIEN_UNIT: u16 = 0x3498;
pub const LIEN_TERM: u16 = 0x3499;
pub const LIEN_RIGHT: u16 = 0x349A;
pub const LIEN_FLOOR: u16 = 0x349B;
pub const APPROVAL_PENDING: u16 = 0x349C;
pub const APPROVAL_NOT_NEEDED: u16 = 0x349D;
pub const POT_LOT: u16 = 0x349E;
pub const LIEN_BINDING: u16 = 0x349F;
pub const LIEN_TEST_WORK: u16 = 0x34A0;
pub const LIEN_PAY: u16 = 0x34A1;
pub const BRIDGE_NOT_OPEN: u16 = 0x34B0;
pub const EXPORT_FORBIDDEN: u16 = 0x34B1;
pub const NOT_EXPORTABLE: u16 = 0x34B2;
pub const TRANSIT_OPEN: u16 = 0x34B4;
pub const RETURN_BASIS_FLOOR: u16 = 0x34B5;
pub const ARRIVAL_UNBACKED: u16 = 0x34B7;
pub const CLASS_ASSET: u16 = 0x34BD;

// Work, entries and issues (NF7–NF9).
pub const FEATURE_OFF: u16 = 0x3801;
pub const PARTY_RULE: u16 = 0x3802;
pub const WORK_AUTH_KIND: u16 = 0x3803;
pub const AUTH_SPENT: u16 = 0x3804;
pub const AUTH_NO: u16 = 0x3805;
pub const STATE_BLOCKS: u16 = 0x3806;
pub const NOT_LIVE: u16 = 0x3807;
pub const SEATS_FULL: u16 = 0x3808;
pub const BALLOT_STATE: u16 = 0x3809;
pub const WRITE_RULE: u16 = 0x380A;
pub const FIELD_STALE: u16 = 0x380B;
pub const TERM_RULE: u16 = 0x380C;
pub const EMISSION_FULL: u16 = 0x380D;
pub const EARN_RULE: u16 = 0x380E;
pub const EARN_TAKEN: u16 = 0x380F;
pub const RULE_RATCHET: u16 = 0x3810;
pub const TERM_ENDED: u16 = 0x3811;
pub const ROLE_RULE: u16 = 0x3812;
pub const ASSET_RETIRED: u16 = 0x3813;
pub const NO_REACH: u16 = 0x3840;
pub const COURT_MAY: u16 = 0x3841;
pub const UNDER_STOP: u16 = 0x3842;
pub const ANCHORED: u16 = 0x3843;
pub const ISSUE_PAUSED: u16 = 0x3844;
pub const REFUND_UNFUNDED: u16 = 0x3845;
pub const STOP_TERM: u16 = 0x3846;
pub const FREEZE_GAP: u16 = 0x3847;
pub const OUT_OF_REACH: u16 = 0x3848;
pub const HOLDER_CHANGED: u16 = 0x3849;
pub const NOT_STOPPED: u16 = 0x384A;
pub const RECOVER_WAIT: u16 = 0x384B;
pub const REVOKE_WINDOW: u16 = 0x384C;
pub const NOT_NARROWER: u16 = 0x384D;
pub const REACH_SHAPE: u16 = 0x384E;
pub const STOP_LIVE: u16 = 0x384F;
pub const NARROWING_PENDING: u16 = 0x3850;
pub const TAKE_OPEN: u16 = 0x3851;
pub const REFUND_ORDER: u16 = 0x3852;
pub const TAKE_TERMS: u16 = 0x3853;
pub const CUT_TIME: u16 = 0x3854;
pub const TAKE_SIZE: u16 = 0x3855;
pub const ENTRY_COUNT: u16 = 0x3856;
pub const ACCOUNT_EXISTS: u16 = 0x3880;
pub const ACCOUNT_RULE: u16 = 0x3881;
pub const ACCOUNT_ASSET: u16 = 0x3882;
pub const ACCOUNT_PAUSED: u16 = 0x3883;
pub const ACCOUNT_SHORT: u16 = 0x3884;
pub const ORDER_MISSING: u16 = 0x3885;
pub const COURT_LIMIT: u16 = 0x3886;
pub const ORDER_PLACED: u16 = 0x3887;
pub const DRAW_STATE: u16 = 0x3888;
pub const DRAW_LIMIT: u16 = 0x3889;
pub const REDEEM_EARLY: u16 = 0x388A;
pub const ESCROW_STATUS: u16 = 0x388B;
pub const ESCROW_CONDITION: u16 = 0x388C;
pub const ESCROW_REFUNDING: u16 = 0x388D;
pub const ISSUE_ESCROW_NOT_DUE: u16 = 0x388E;
pub const ESCROW_COVER: u16 = 0x388F;
pub const ESCROW_RAISE: u16 = 0x3890;
pub const ESCROW_ISSUE: u16 = 0x3891;
pub const ORDER_NOT_DUE: u16 = 0x3892;
pub const HOLDER_LIMIT: u16 = 0x3893;
pub const HOLDING_LIMIT: u16 = 0x3894;
pub const MINT_LIMIT: u16 = 0x3895;
pub const CONTROL_THRESHOLD: u16 = 0x3896;
pub const LIEN_RANK: u16 = 0x3897;
pub const DATES_FEEDER: u16 = 0x3898;
pub const CATEGORY_LIMIT: u16 = 0x3899;
pub const LIEN_SALE: u16 = 0x389A;
pub const LIEN_RESERVE: u16 = 0x389B;
pub const REFUND_KEPT: u16 = 0x389C;
pub const STAKE_AMOUNT: u16 = 0x389D;

// System faults: the node halts.
pub const INVARIANT: u16 = 0xF001;
pub const SYSTEM_OVERFLOW: u16 = 0xF002;
pub const MISSING_STATE: u16 = 0xF003;
pub const CONSERVATION: u16 = 0xF004;

/// Whether the admission table includes this code (P40 §4.1). A refusal
/// at admission keeps the nonce and costs nothing. For a handler result
/// consult the receipt and the applicable signer and operation rules.
/// The table includes P40's 0x0100-0x03FF,
/// 0x2903 NOT_PENDING_RECIPIENT, which CHAIN-SPEC 1.10 makes a step-9
/// check of PENDING_CLAIM only; 0x2907 CLAIM_CREDITS_EXCEEDED, AWARD_CLAIM's
/// (1.13); 0x2109 IDENTITY_HELD and 0x210B KEEP_CLOSED, 5.7's step-9
/// checks; 0x210D IMPORT_RUNNING, rule version 6's (1.14); 0x2507
/// WAVES_IMPORT_RUNNING, rule version 7's (1.15); 0x2811
/// PTDH_VOTES_NOT_OPEN, the pTDH row's (P65 section 1); and 0x2115
/// MERGE_NOT_ALL_SIGNED, IDENTITY_MERGE's (P61, rule version 10); 0x2217
/// KEY_IN_USE, a member approval's (rule version 15); and the champions'
/// step-9 checks, 0x3140 CHAMPION_FROZEN, 0x3150 CHAMPION_PAUSED, 0x3144
/// DAILY_OUT and 0x3152 CHAMPION_SIGNER (rule version 17); and
/// 0x315B SIGNED_BEFORE_KEYS, a key-type-2 grant at a champion signed below
/// rule version 18 (proposed); and private groups' four that only the
/// key-epoch envelope's step 9 gives: 0x251B GROUP_DAY_CAP, 0x251C
/// GROUP_PAYER_INACTIVE, 0x251D GROUP_CAP_ASSET and 0x2521 GROUP_PAY_ENDED.
/// Private groups' other codes are a handler's too (the wallet operations'
/// and the joiner form's checks), so they depend on the key type, which
/// `is_inadmissible_for` reads for KEY_EPOCH_PROPOSAL alone, which only the
/// epoch key signs.
/// DAILY_OUT is also a handler's failure, charged, when what the handler
/// moves out passes the cap; the code alone says step 9's. 0x2101
/// ADDRESS_BOUND depends on the
/// operation (`is_inadmissible_for`), and four codes on the step that gives
/// them, so the code alone cannot say and this returns false: 0x210C
/// MERGED, step 9's for a merged principal and RATING_SET's handler's for
/// a merged target; 0x1009 WORK_EXHAUSTED, step 9's when `maxWork` is
/// below the work bound (inadmissible, free) and the handler's when it runs
/// out (a failure, charged on all of `maxWork`, 5.4); and 0x3157
/// NOT_RELEASED and 0x3158 TERM_CLOSED, step 9's one-key rule's (header
/// field 4, free) and the term key's grant's in CAPABILITY_GRANT's handler
/// (header field 2 or 9, charged).
pub fn is_inadmissible(code: u16) -> bool {
    (0x0100..0x0400).contains(&code)
        || matches!(
            code,
            NOT_PENDING_RECIPIENT
                | CLAIM_CREDITS_EXCEEDED
                | SIGNED_BEFORE_HOLD
                | IDENTITY_HELD
                | KEEP_CLOSED
                | IMPORT_RUNNING
                | WAVES_IMPORT_RUNNING
                | PTDH_VOTES_NOT_OPEN
                | MERGE_NOT_ALL_SIGNED
                | KEY_IN_USE
                | OVER_WINDOW
                | HOLD_FULL
                | HOLD_EXISTS
                | NOT_A_PAYMENT
                | NO_SUCH_HOLD
                | CHAMPION_FROZEN
                | CHAMPION_PAUSED
                | DAILY_OUT
                | CHAMPION_SIGNER
                | SIGNED_BEFORE_KEYS
                | GROUP_DAY_CAP
                | GROUP_PAYER_INACTIVE
                | GROUP_CAP_ASSET
                | GROUP_PAY_ENDED
        )
}

/// `is_inadmissible` for a code an operation returned: 0x2101 ADDRESS_BOUND
/// is inadmissible for PENDING_CLAIM, AWARD_DELIVERY_SET and AWARD_CLAIM
/// (principal zero on a bound address, CHAIN-SPEC 1.10's and 1.13's step
/// 9) and a handler failure for IDENTITY_CREATE (P40 §6.1). The award
/// operations' handlers fail only with 0x1009 (1.13), so their 0x210C
/// MERGED is step 9's, and so is AWARD_CLAIM's 0x1007 INSUFFICIENT_BALANCE,
/// its amount above the claimable: both inadmissible. IDENTITY_MERGE's
/// 0x2212 POLICY_ON_MEMBER is step 9's too (P61, rule version 10, under
/// wallet rules: an entry's wallet whose own rule its one key does not
/// meet), where IDENTITY_JOIN's and POLICY_SET's are their handlers'.
/// KEY_EPOCH_PROPOSAL runs in the key-epoch envelope alone, where every
/// check is admission's, so any code it gives is inadmissible (P61 rule
/// version 17). DELIVERY_FEE_CLAIM's checks are all admission's (P61 1.31,
/// rule version 18): its 0x1002 NOT_FOUND, 0x2D13 JOB_STATE, 0x2D14
/// NOT_RELAYER and 0x2D15 RELAYER_NOT_BOUND are inadmissible, where the
/// export's, the fund's and the settle's are their handlers'.
///
/// KEY_EPOCH_COMMIT has two forms the operation alone does not tell apart:
/// a joiner's, which a wallet signs and whose handler's refusals (0x2513,
/// 0x2515, 0x2519 and the rest) are failures it is charged for, which is
/// what this answers; and the epoch key's, where every code is
/// admission's, inadmissible. `is_inadmissible_signed` reads the key type.
pub fn is_inadmissible_for(op_type: u16, code: u16) -> bool {
    use crate::ops::code::{AWARD_CLAIM, AWARD_DELIVERY_SET, DELIVERY_FEE_CLAIM, IDENTITY_MERGE, KEY_EPOCH_PROPOSAL};
    is_inadmissible(code)
        || (op_type == KEY_EPOCH_PROPOSAL && code != OK)
        || (crate::ops::ADDRESS_ACCOUNT_OPS.contains(&op_type) && code == ADDRESS_BOUND)
        || (matches!(op_type, AWARD_DELIVERY_SET | AWARD_CLAIM) && code == MERGED)
        || (op_type == AWARD_CLAIM && code == INSUFFICIENT_BALANCE)
        || (op_type == IDENTITY_MERGE && code == POLICY_ON_MEMBER)
        || (op_type == DELIVERY_FEE_CLAIM && matches!(code, NOT_FOUND | JOB_STATE | NOT_RELAYER | RELAYER_NOT_BOUND))
}

/// `is_inadmissible_for` with the signer's key type: a group's epoch key
/// (key type 4, P61 "Private groups") signs only the key-epoch envelope,
/// whose every check is admission's, so any code but 0 is inadmissible.
pub fn is_inadmissible_signed(op_type: u16, key_type: u8, code: u16) -> bool {
    (key_type == crate::private_groups::KEY_TYPE_EPOCH && code != OK) || is_inadmissible_for(op_type, code)
}

/// A refusal: the code and its field detail (P40 §2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reject {
    pub code: u16,
    pub detail: u32,
}

impl Reject {
    /// A code that names no field.
    pub const fn new(code: u16) -> Reject {
        Reject { code, detail: 0 }
    }

    /// A code naming body field `f` (1-based) and item `i` (1-based, 0 for
    /// the field as a whole).
    pub const fn field(code: u16, f: u32, i: u32) -> Reject {
        Reject { code, detail: detail(f, i) }
    }

    /// A code naming header field `n` (P28 §7.1 numbering, 1-15).
    pub const fn header(code: u16, n: u32) -> Reject {
        Reject { code, detail: detail(HEADER_FIELD + n, 0) }
    }

    /// A code naming item `i` (1-based) of the signature list.
    pub const fn signatures(code: u16, i: u32) -> Reject {
        Reject { code, detail: detail(SIGNATURE_FIELD, i) }
    }
}

impl core::fmt::Display for Reject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "0x{:04X} {} (detail 0x{:08X})", self.code, name(self.code), self.detail)
    }
}

impl std::error::Error for Reject {}

/// Header field `n` is detail field `0x100 + n`.
pub const HEADER_FIELD: u32 = 0x100;
/// The signature list is detail field `0x200`.
pub const SIGNATURE_FIELD: u32 = 0x200;

/// `detail = (f << 16) | i` (P40 §2.6).
pub const fn detail(f: u32, i: u32) -> u32 {
    (f << 16) | (i & 0xffff)
}

/// Every code of P40 §4.2 and §4.3, and those CHAIN-SPEC (P61) adds, with
/// its name, ascending.
pub static REGISTRY: [(u16, &str); 719] = [
    (OK, "OK"),
    (MALFORMED, "MALFORMED"),
    (TRAILING_BYTES, "TRAILING_BYTES"),
    (OVERSIZE, "OVERSIZE"),
    (WRONG_NETWORK, "WRONG_NETWORK"),
    (UNKNOWN_SCHEMA, "UNKNOWN_SCHEMA"),
    (UNKNOWN_OP, "UNKNOWN_OP"),
    (UNKNOWN_VERSION, "UNKNOWN_VERSION"),
    (RULE_VERSION_NOT_ACCEPTED, "RULE_VERSION_NOT_ACCEPTED"),
    (FIELD_BOUND, "FIELD_BOUND"),
    (BAD_ENUM, "BAD_ENUM"),
    (BAD_TEXT, "BAD_TEXT"),
    (UNSORTED_SET, "UNSORTED_SET"),
    (FIELD_RULE, "FIELD_RULE"),
    (HEADER_RULE, "HEADER_RULE"),
    (SIGNATURE_LIST, "SIGNATURE_LIST"),
    (SYSTEM_TYPE, "SYSTEM_TYPE"),
    (BAD_CID, "BAD_CID"),
    (BAD_SIGNATURE, "BAD_SIGNATURE"),
    (NONCANONICAL_SIGNATURE, "NONCANONICAL_SIGNATURE"),
    (KEY_CLASS, "KEY_CLASS"),
    (KEY_TYPE_NOT_ALLOWED, "KEY_TYPE_NOT_ALLOWED"),
    (KEY_NOT_BOUND, "KEY_NOT_BOUND"),
    (KEY_REVOKED, "KEY_REVOKED"),
    (GRANT_INACTIVE, "GRANT_INACTIVE"),
    (OP_NOT_GRANTED, "OP_NOT_GRANTED"),
    (PRINCIPAL_INACTIVE, "PRINCIPAL_INACTIVE"),
    (PRINCIPAL_RECONCILING, "PRINCIPAL_RECONCILING"),
    (PROXY_KEY_NOT_ALLOWED, "PROXY_KEY_NOT_ALLOWED"),
    (PRE_IDENTITY_OP, "PRE_IDENTITY_OP"),
    (WALLET_ONLY_OP, "WALLET_ONLY_OP"),
    (NAMESPACE_NOT_OWN, "NAMESPACE_NOT_OWN"),
    (CONTRACT_PROOF_INVALID, "CONTRACT_PROOF_INVALID"),
    (WEBAUTHN_CLIENT_DATA, "WEBAUTHN_CLIENT_DATA"),
    (WEBAUTHN_FLAGS, "WEBAUTHN_FLAGS"),
    (SIGNER_THRESHOLD, "SIGNER_THRESHOLD"),
    (TIP_NEEDS_MONEY, "TIP_NEEDS_MONEY"),
    (FEE_ALLOWANCE_SPENT, "FEE_ALLOWANCE_SPENT"),
    (KEY_DESC, "KEY_DESC"),
    (WALLET_LOCKED, "WALLET_LOCKED"),
    (OVER_DAILY_LIMIT, "OVER_DAILY_LIMIT"),
    (LOCK_REFUSED, "LOCK_REFUSED"),
    (WALLET_POLICY_UNREADABLE, "WALLET_POLICY_UNREADABLE"),
    (KEY_ON_APPROVAL_WALLET, "KEY_ON_APPROVAL_WALLET"),
    (APPROVAL_ON_KEY_WALLET, "APPROVAL_ON_KEY_WALLET"),
    (NONCE, "NONCE"),
    (NOT_YET_VALID, "NOT_YET_VALID"),
    (EXPIRED, "EXPIRED"),
    (VALIDITY_TOO_LONG, "VALIDITY_TOO_LONG"),
    (FEE_UNCOVERED, "FEE_UNCOVERED"),
    (SPONSOR_INVALID, "SPONSOR_INVALID"),
    (SPONSOR_CAP, "SPONSOR_CAP"),
    (SPONSOR_NOT_ELIGIBLE, "SPONSOR_NOT_ELIGIBLE"),
    (FEE_MODE_NOT_ALLOWED, "FEE_MODE_NOT_ALLOWED"),
    (WORK_TOO_HIGH, "WORK_TOO_HIGH"),
    (BLOCK_WORK_FULL, "BLOCK_WORK_FULL"),
    (BLOCK_LIMIT, "BLOCK_LIMIT"),
    (NONCE_WINDOW, "NONCE_WINDOW"),
    (PENDING_CAP, "PENDING_CAP"),
    (REPLACEMENT_UNDERPRICED, "REPLACEMENT_UNDERPRICED"),
    (UNDERPRICED, "UNDERPRICED"),
    (MEMPOOL_TTL, "MEMPOOL_TTL"),
    (VMSG_KEY_UNKNOWN, "VMSG_KEY_UNKNOWN"),
    (VMSG_DUPLICATE, "VMSG_DUPLICATE"),
    (VMSG_EPOCH, "VMSG_EPOCH"),
    (VMSG_BLOCK_HASH, "VMSG_BLOCK_HASH"),
    (VMSG_DELISTED, "VMSG_DELISTED"),
    (VMSG_BAD_SIGNATURE, "VMSG_BAD_SIGNATURE"),
    (VMSG_BLOCK_LIMIT, "VMSG_BLOCK_LIMIT"),
    (VMSG_EXIT_RECORDED, "VMSG_EXIT_RECORDED"),
    (VMSG_KEY_TYPE, "VMSG_KEY_TYPE"),
    (SYSTEM_TX_MISMATCH, "SYSTEM_TX_MISMATCH"),
    (ETH_UPDATE_INVALID, "ETH_UPDATE_INVALID"),
    (TDH_APPLY_INVALID, "TDH_APPLY_INVALID"),
    (VOTE_DAY_CLOSED, "VOTE_DAY_CLOSED"),
    (VOTE_SLOT_ZERO, "VOTE_SLOT_ZERO"),
    (SLOT_NOT_ABOVE_PARENT, "SLOT_NOT_ABOVE_PARENT"),
    (HEADER_FIELD_RULE, "HEADER_FIELD"),
    (EXECUTION_MISMATCH, "EXECUTION_MISMATCH"),
    (TDH_ATTEST_ROUND, "TDH_ATTEST_ROUND"),
    (TDH_ATTEST_WINDOW, "TDH_ATTEST_WINDOW"),
    (TDH_ATTEST_DAY_NOT_STARTED, "TDH_ATTEST_DAY_NOT_STARTED"),
    (TDH_ATTEST_SIGNER, "TDH_ATTEST_SIGNER"),
    (TDH_ATTEST_SIGNATURE, "TDH_ATTEST_SIGNATURE"),
    (TDH_ATTEST_ROOT_HELD, "TDH_ATTEST_ROOT_HELD"),
    (TDH_ATTEST_NOTHING_NEW, "TDH_ATTEST_NOTHING_NEW"),
    (TDH_ATTEST_ITEMS, "TDH_ATTEST_ITEMS"),
    (TDH_ATTEST_KEYS, "TDH_ATTEST_KEYS"),
    (SYSTEM_ORDER, "SYSTEM_ORDER"),
    (TDH_APPLY_NOT_PASSED, "TDH_APPLY_NOT_PASSED"),
    (TDH_APPLY_WITH_AUTH, "TDH_APPLY_WITH_AUTH"),
    (ETH_ATTEST_HEAD, "ETH_ATTEST_HEAD"),
    (ETH_ATTEST_ROUND, "ETH_ATTEST_ROUND"),
    (ETH_ATTEST_SIGNER, "ETH_ATTEST_SIGNER"),
    (ETH_ATTEST_SIGNATURE, "ETH_ATTEST_SIGNATURE"),
    (ETH_ATTEST_NOTHING_NEW, "ETH_ATTEST_NOTHING_NEW"),
    (ETH_ATTEST_ITEMS, "ETH_ATTEST_ITEMS"),
    (ETH_ATTEST_FULL, "ETH_ATTEST_FULL"),
    (ETH_EVENTS_HEAD, "ETH_EVENTS_HEAD"),
    (ETH_EVENTS_FORM, "ETH_EVENTS_FORM"),
    (ETH_EVENTS_LINK, "ETH_EVENTS_LINK"),
    (ETH_EVENTS_ITEMS, "ETH_EVENTS_ITEMS"),
    (OVER_WINDOW, "OVER_WINDOW"),
    (HOLD_FULL, "HOLD_FULL"),
    (HOLD_EXISTS, "HOLD_EXISTS"),
    (NOT_A_PAYMENT, "NOT_A_PAYMENT"),
    (NO_SUCH_HOLD, "NO_SUCH_HOLD"),
    (STALE_VERSION, "STALE_VERSION"),
    (NOT_FOUND, "NOT_FOUND"),
    (ALREADY_EXISTS, "ALREADY_EXISTS"),
    (NOT_AUTHORIZED_FOR_OBJECT, "NOT_AUTHORIZED_FOR_OBJECT"),
    (OUT_OF_SCOPE, "OUT_OF_SCOPE"),
    (LIMIT, "LIMIT"),
    (INSUFFICIENT_BALANCE, "INSUFFICIENT_BALANCE"),
    (ARITHMETIC, "ARITHMETIC"),
    (WORK_EXHAUSTED, "WORK_EXHAUSTED"),
    (DEPOSIT_UNPAID, "DEPOSIT_UNPAID"),
    (FROZEN, "FROZEN"),
    (NO_CHANGE, "NO_CHANGE"),
    (OVER_GRANT_BUDGET, "OVER_GRANT_BUDGET"),
    (EXPIRED_AT_EXECUTION, "EXPIRED_AT_EXECUTION"),
    (TARGET_INACTIVE, "TARGET_INACTIVE"),
    (NOT_ANCHOR, "NOT_ANCHOR"),
    (ALLOWANCE_INSUFFICIENT, "ALLOWANCE_INSUFFICIENT"),
    (STALE_REFERENCE, "STALE_REFERENCE"),
    (INVALID_PROOF, "INVALID_PROOF"),
    (ALREADY_CONSUMED, "ALREADY_CONSUMED"),
    (CYCLE_NOT_APPLIED, "CYCLE_NOT_APPLIED"),
    (INPUT_FROZEN, "INPUT_FROZEN"),
    (ADDRESS_BOUND, "ADDRESS_BOUND"),
    (CLUSTER_BOUND, "CLUSTER_BOUND"),
    (HANDLE_TAKEN, "HANDLE_TAKEN"),
    (HANDLE_RESERVED, "HANDLE_RESERVED"),
    (LEGACY_UNKNOWN, "LEGACY_UNKNOWN"),
    (LEGACY_SIGNER, "LEGACY_SIGNER"),
    (LEGACY_EXPIRED, "LEGACY_EXPIRED"),
    (ANCHOR_NOT_BOUND, "ANCHOR_NOT_BOUND"),
    (IDENTITY_HELD, "IDENTITY_HELD"),
    (TDH_NOT_APPLIED, "TDH_NOT_APPLIED"),
    (KEEP_CLOSED, "KEEP_CLOSED"),
    (MERGED, "MERGED"),
    (IMPORT_RUNNING, "IMPORT_RUNNING"),
    (REJOIN_WAIT, "REJOIN_WAIT"),
    (IDENTITY_FULL, "IDENTITY_FULL"),
    (LAST_WALLET, "LAST_WALLET"),
    (NOT_IN_IDENTITY, "NOT_IN_IDENTITY"),
    (REMOVE_NOT_SELF, "REMOVE_NOT_SELF"),
    (MERGE_OVER_CAP, "MERGE_OVER_CAP"),
    (MERGE_RUNNING, "MERGE_RUNNING"),
    (MERGE_NOT_ALL_SIGNED, "MERGE_NOT_ALL_SIGNED"),
    (NOT_SENIOR, "NOT_SENIOR"),
    (CHANGE_LIMIT, "CHANGE_LIMIT"),
    (MERGE_TDH_LENT, "MERGE_TDH_LENT"),
    (NOT_DELEGATE, "NOT_DELEGATE"),
    (NO_DELEGATE, "NO_DELEGATE"),
    (DELEGATION_ABSENT, "DELEGATION_ABSENT"),
    (NOT_DELEGATOR, "NOT_DELEGATOR"),
    (NOT_MANAGER, "NOT_MANAGER"),
    (DELEGATION_TERM, "DELEGATION_TERM"),
    (PRIMARY_NOT_BOUND, "PRIMARY_NOT_BOUND"),
    (APPROVER_NOT_COUNTED, "APPROVER_NOT_COUNTED"),
    (APPROVER_SIGNS_BY_KEY, "APPROVER_SIGNS_BY_KEY"),
    (HANDLE_TOO_SHORT, "HANDLE_TOO_SHORT"),
    (HANDLE_CLAIM_WAIT, "HANDLE_CLAIM_WAIT"),
    (HANDLE_TDH_LOW, "HANDLE_TDH_LOW"),
    (HANDLE_LEVEL_LOW, "HANDLE_LEVEL_LOW"),
    (SKIP_RANGE, "SKIP_RANGE"),
    (KEY_NOT_ACTIVE, "KEY_NOT_ACTIVE"),
    (KEY_RESERVED, "KEY_RESERVED"),
    (KEY_ALREADY_ENROLLED, "KEY_ALREADY_ENROLLED"),
    (MEMBER_UNPROVEN, "MEMBER_UNPROVEN"),
    (TOO_MANY_PROPOSALS, "TOO_MANY_PROPOSALS"),
    (PROPOSAL_CLOSED, "PROPOSAL_CLOSED"),
    (REP_NOT_SETTLED, "REP_NOT_SETTLED"),
    (NOT_PROPOSAL_MODE, "NOT_PROPOSAL_MODE"),
    (CREATOR_NOT_ELIGIBLE, "CREATOR_NOT_ELIGIBLE"),
    (PROPOSAL_APPROVAL_INVALID, "PROPOSAL_APPROVAL_INVALID"),
    (RULE_NOT_MET, "RULE_NOT_MET"),
    (MEMBER_NOT_BOUND, "MEMBER_NOT_BOUND"),
    (RECOVERY_PENDING, "RECOVERY_PENDING"),
    (POLICY_NOT_DIRECT, "POLICY_NOT_DIRECT"),
    (WEAKENING_PENDING, "WEAKENING_PENDING"),
    (POLICY_ON_MEMBER, "POLICY_ON_MEMBER"),
    (SEAT_NEEDS_POLICY, "SEAT_NEEDS_POLICY"),
    (APPROVAL_SIGNERS, "APPROVAL_SIGNERS"),
    (APPROVAL_FORM, "APPROVAL_FORM"),
    (APPROVAL_NOT_OWN, "APPROVAL_NOT_OWN"),
    (KEY_IN_USE, "KEY_IN_USE"),
    (RULE_NEEDS_KEY, "RULE_NEEDS_KEY"),
    (DEVICE_OUTLIVES_KEY, "DEVICE_OUTLIVES_KEY"),
    (DEVICE_LIFETIME, "DEVICE_LIFETIME"),
    (DEVICE_WALLET_FIELD, "DEVICE_WALLET_FIELD"),
    (SESSION_KEY_LIMIT, "SESSION_KEY_LIMIT"),
    (GRANT_LIMIT, "GRANT_LIMIT"),
    (GRANT_NOT_OFFERED, "GRANT_NOT_OFFERED"),
    (GRANT_NOT_LIVE, "GRANT_NOT_LIVE"),
    (CUTOFF_NOT_ALLOWED, "CUTOFF_NOT_ALLOWED"),
    (GRANT_DELAY_REQUIRED, "GRANT_DELAY_REQUIRED"),
    (GROUP_NOT_FOUND, "GROUP_NOT_FOUND"),
    (ROLE_EXCEEDS_ISSUER, "ROLE_EXCEEDS_ISSUER"),
    (WAVE_CLOSED, "WAVE_CLOSED"),
    (CAP_LOWERED, "CAP_LOWERED"),
    (DESIGNATED, "DESIGNATED"),
    (SUBJECT_NOT_IN_WAVE, "SUBJECT_NOT_IN_WAVE"),
    (DECISION_LIMIT, "DECISION_LIMIT"),
    (DECISIONS_LIVE, "DECISIONS_LIVE"),
    (WAVES_IMPORT_RUNNING, "WAVES_IMPORT_RUNNING"),
    (CURATION_CLOSED, "CURATION_CLOSED"),
    (PRIVATE_GROUP_ABSENT, "PRIVATE_GROUP_ABSENT"),
    (PRIVATE_GROUP_RESTARTED, "PRIVATE_GROUP_RESTARTED"),
    (WAVE_HAS_GROUP, "WAVE_HAS_GROUP"),
    (EPOCH_MISMATCH, "EPOCH_MISMATCH"),
    (REF_SLOT_STALE, "REF_SLOT_STALE"),
    (COMMIT_WINDOW_FULL, "COMMIT_WINDOW_FULL"),
    (PROPOSAL_INDEX, "PROPOSAL_INDEX"),
    (REPAIR_TARGET, "REPAIR_TARGET"),
    (REPAIR_NOT_ALLOWED, "REPAIR_NOT_ALLOWED"),
    (GROUP_RATE, "GROUP_RATE"),
    (KEY_SOURCE, "KEY_SOURCE"),
    (GROUP_DAY_CAP, "GROUP_DAY_CAP"),
    (GROUP_PAYER_INACTIVE, "GROUP_PAYER_INACTIVE"),
    (GROUP_CAP_ASSET, "GROUP_CAP_ASSET"),
    (GROUP_NOT_PUBLIC, "GROUP_NOT_PUBLIC"),
    (JOINER_NOT_READER, "JOINER_NOT_READER"),
    (REWIND_TOO_DEEP, "REWIND_TOO_DEEP"),
    (GROUP_PAY_ENDED, "GROUP_PAY_ENDED"),
    (RESULT_PENDING, "RESULT_PENDING"),
    (VOTING_CLOSED, "VOTING_CLOSED"),
    (OVER_CREDIT, "OVER_CREDIT"),
    (NEGATIVE_FORBIDDEN, "NEGATIVE_FORBIDDEN"),
    (ENTRY_LIMIT, "ENTRY_LIMIT"),
    (DECISION_NOT_OPEN, "DECISION_NOT_OPEN"),
    (DECISION_NOT_DRAFT, "DECISION_NOT_DRAFT"),
    (PARTICIPATION_CLOSED, "PARTICIPATION_CLOSED"),
    (ENTRY_NOT_ACTIVE, "ENTRY_NOT_ACTIVE"),
    (NOT_ELIGIBLE, "NOT_ELIGIBLE"),
    (OVER_CAP, "OVER_CAP"),
    (VOTE_OUT_OF_RANGE, "VOTE_OUT_OF_RANGE"),
    (VOTE_LIMIT, "VOTE_LIMIT"),
    (BUDGET_SCOPE_MISMATCH, "BUDGET_SCOPE_MISMATCH"),
    (SCHEDULE_IN_PAST, "SCHEDULE_IN_PAST"),
    (PAUSE_IN_PAST, "PAUSE_IN_PAST"),
    (PAUSE_ENDED, "PAUSE_ENDED"),
    (PAUSE_START_IMMUTABLE, "PAUSE_START_IMMUTABLE"),
    (PAUSE_LIMIT, "PAUSE_LIMIT"),
    (CREDIT_STALE, "CREDIT_STALE"),
    (ACTIVE_ENTRY_LIMIT, "ACTIVE_ENTRY_LIMIT"),
    (ENTRY_NOT_IN_DECISION, "ENTRY_NOT_IN_DECISION"),
    (POLL_CLOSED, "POLL_CLOSED"),
    (POLL_CHOICES, "POLL_CHOICES"),
    (POLL_NOT_ELIGIBLE, "POLL_NOT_ELIGIBLE"),
    (POLL_LIMIT, "POLL_LIMIT"),
    (RESULT_NOT_DUE, "RESULT_NOT_DUE"),
    (VOTES_REDUCING, "VOTES_REDUCING"),
    (EDIT_WINDOW_CLOSED, "EDIT_WINDOW_CLOSED"),
    (SELF_RATING, "SELF_RATING"),
    (OVER_RATING_BUDGET, "OVER_RATING_BUDGET"),
    (CATEGORY_NOT_FOUND, "CATEGORY_NOT_FOUND"),
    (RATING_LIMIT, "RATING_LIMIT"),
    (REDUCTION_UNDER_WAY, "REDUCTION_UNDER_WAY"),
    (PTDH_CAP, "PTDH_CAP"),
    (PTDH_GRANT_ABSENT, "PTDH_GRANT_ABSENT"),
    (PTDH_NOT_GRANTEE, "PTDH_NOT_GRANTEE"),
    (PTDH_OUT_OF_SCOPE, "PTDH_OUT_OF_SCOPE"),
    (PTDH_LAPSED, "PTDH_LAPSED"),
    (PTDH_GRANT_USED, "PTDH_GRANT_USED"),
    (PTDH_NOT_LIVE, "PTDH_NOT_LIVE"),
    (PTDH_NOT_PARTY, "PTDH_NOT_PARTY"),
    (PTDH_SCOPE_TARGET, "PTDH_SCOPE_TARGET"),
    (PTDH_SCOPE_OVERLAP, "PTDH_SCOPE_OVERLAP"),
    (PTDH_TOO_MANY, "PTDH_TOO_MANY"),
    (PTDH_END_DAY, "PTDH_END_DAY"),
    (PTDH_SELF_GRANT, "PTDH_SELF_GRANT"),
    (PTDH_GRANTEE_KIND, "PTDH_GRANTEE_KIND"),
    (PTDH_REDUCTION_UNDER_WAY, "PTDH_REDUCTION_UNDER_WAY"),
    (PTDH_RATING_NOT_OURS, "PTDH_RATING_NOT_OURS"),
    (PTDH_VOTES_NOT_OPEN, "PTDH_VOTES_NOT_OPEN"),
    (PTDH_CAP_REP, "PTDH_CAP_REP"),
    (PTDH_CAP_NIC, "PTDH_CAP_NIC"),
    (PTDH_CAP_WAVE_REP, "PTDH_CAP_WAVE_REP"),
    (SELF_TRANSFER, "SELF_TRANSFER"),
    (PENDING_LIMIT, "PENDING_LIMIT"),
    (NOT_PENDING_RECIPIENT, "NOT_PENDING_RECIPIENT"),
    (PAYOUT_CYCLE, "PAYOUT_CYCLE"),
    (PAYOUT_KEY_NOT_OWN, "PAYOUT_KEY_NOT_OWN"),
    (PENDING_TOO_SMALL, "PENDING_TOO_SMALL"),
    (CLAIM_CREDITS_EXCEEDED, "CLAIM_CREDITS_EXCEEDED"),
    (SPEND_ALLOWANCE_EXPIRED, "SPEND_ALLOWANCE_EXPIRED"),
    (SPEND_ALLOWANCE_EXCEEDED, "SPEND_ALLOWANCE_EXCEEDED"),
    (SPEND_ALLOWANCE_EXTENDED, "SPEND_ALLOWANCE_EXTENDED"),
    (SPEND_ALLOWANCE_LIMIT, "SPEND_ALLOWANCE_LIMIT"),
    (TEST_ASSET_TRANSFER, "TEST_ASSET_TRANSFER"),
    (SIGNED_BEFORE_HOLD, "SIGNED_BEFORE_HOLD"),
    (ALLOWANCE_NOT_LIVE, "ALLOWANCE_NOT_LIVE"),
    (ESCROW_TERMINAL, "ESCROW_TERMINAL"),
    (OVERBOOKED, "OVERBOOKED"),
    (ESCROW_NOT_FUNDED, "ESCROW_NOT_FUNDED"),
    (ESCROW_NOT_DUE, "ESCROW_NOT_DUE"),
    (ESCROW_CONDITION_UNMET, "ESCROW_CONDITION_UNMET"),
    (ESCROW_PAST_DEADLINE, "ESCROW_PAST_DEADLINE"),
    (ESCROW_ASSET_RETIRED, "ESCROW_ASSET_RETIRED"),
    (HASHLOCK_NOT_RECIPIENT, "HASHLOCK_NOT_RECIPIENT"),
    (HASHLOCK_CLOSED, "HASHLOCK_CLOSED"),
    (HASHLOCK_PREIMAGE, "HASHLOCK_PREIMAGE"),
    (HASHLOCK_NOT_DUE, "HASHLOCK_NOT_DUE"),
    (HASHLOCK_ASSET, "HASHLOCK_ASSET"),
    (STANDING_FIELD, "STANDING_FIELD"),
    (CONDITION_INVALID, "CONDITION_INVALID"),
    (STORE_INVALID, "STORE_INVALID"),
    (STANDING_LIMIT, "STANDING_LIMIT"),
    (STANDING_STATE, "STANDING_STATE"),
    (SEAT_TAKEN, "SEAT_TAKEN"),
    (ALREADY_IN, "ALREADY_IN"),
    (CONDITION_FALSE, "CONDITION_FALSE"),
    (PROOF_INVALID, "PROOF_INVALID"),
    (NOT_DUE, "NOT_DUE"),
    (HOLDING_LAPSED, "HOLDING_LAPSED"),
    (MOVE_TOO_SOON, "MOVE_TOO_SOON"),
    (ATTESTATION_INVALID, "ATTESTATION_INVALID"),
    (VERSION_MISMATCH, "VERSION_MISMATCH"),
    (SERVING_REQUIRED, "SERVING_REQUIRED"),
    (NOT_PARTICIPANT, "NOT_PARTICIPANT"),
    (FOLLOW_MISMATCH, "FOLLOW_MISMATCH"),
    (LEAF_CHAIN, "LEAF_CHAIN"),
    (LEAF_NOT_ROOTED, "LEAF_NOT_ROOTED"),
    (LEAF_NOT_SIGNED, "LEAF_NOT_SIGNED"),
    (STORE_CLOSED, "STORE_CLOSED"),
    (NOT_SETTLED, "NOT_SETTLED"),
    (STANDING_ASSET_RETIRED, "STANDING_ASSET_RETIRED"),
    (SEAT_FREE, "SEAT_FREE"),
    (REVEAL_BUDGET, "REVEAL_BUDGET"),
    (STORE_IN_USE, "STORE_IN_USE"),
    (LEAF_FROZEN, "LEAF_FROZEN"),
    (NOT_IN_ROSTER, "NOT_IN_ROSTER"),
    (NOT_CONFLICTING, "NOT_CONFLICTING"),
    (FAULT_RECORDED, "FAULT_RECORDED"),
    (EVIDENCE_TOO_OLD, "EVIDENCE_TOO_OLD"),
    (VOTE_WINDOW, "VOTE_WINDOW"),
    (VOTE_CHECKPOINTS, "VOTE_CHECKPOINTS"),
    (VOTE_ROSTER, "VOTE_ROSTER"),
    (VOTE_COUNTS, "VOTE_COUNTS"),
    (VOTE_REPEATED, "VOTE_REPEATED"),
    (VOTE_SIGNATURE, "VOTE_SIGNATURE"),
    (NOT_PROPOSER, "NOT_PROPOSER"),
    (RANDAO_REVEAL, "RANDAO_REVEAL"),
    (AUTH_KIND, "AUTH_KIND"),
    (AUTH_KEYS, "AUTH_KEYS"),
    (AUTH_POP, "AUTH_POP"),
    (AUTH_ACCOUNT, "AUTH_ACCOUNT"),
    (AUTH_VERSION, "AUTH_VERSION"),
    (AUTH_DAY, "AUTH_DAY"),
    (AUTH_NO_TDH, "AUTH_NO_TDH"),
    (KEY_NAMED, "KEY_NAMED"),
    (KEY_CHANGED, "KEY_CHANGED"),
    (AUTH_GRANT_SEEN, "AUTH_GRANT_SEEN"),
    (KEY_BARRED, "KEY_BARRED"),
    (AUTH_LIST_FULL, "AUTH_LIST_FULL"),
    (AUTH_GRANT_CLOSED, "AUTH_GRANT_CLOSED"),
    (REJOIN_DAY, "REJOIN_DAY"),
    (REJOIN_KEY, "REJOIN_KEY"),
    (REJOIN_NOT_DUE, "REJOIN_NOT_DUE"),
    (FAULT_KIND, "FAULT_KIND"),
    (PROPOSAL_FORM, "PROPOSAL_FORM"),
    (PROPOSAL_SIGNATURE, "PROPOSAL_SIGNATURE"),
    (STAGED_FORM, "STAGED_FORM"),
    (STAGED_HELD, "STAGED_HELD"),
    (DESC_INCOMPLETE, "DESC_INCOMPLETE"),
    (STAGED_LIMIT, "STAGED_LIMIT"),
    (GENESIS_FILES, "GENESIS_FILES"),
    (AUTH_REF_BLOCK, "AUTH_REF_BLOCK"),
    (AUTH_KEY_FENCED, "AUTH_KEY_FENCED"),
    (AUTH_VERSION_FAR, "AUTH_VERSION_FAR"),
    (OUTBOX_FULL, "OUTBOX_FULL"),
    (OUTBOX_WINDOW, "OUTBOX_WINDOW"),
    (LANE_SEQ, "LANE_SEQ"),
    (VOID_TARGET, "VOID_TARGET"),
    (NOTICE_TOO_SHORT, "NOTICE_TOO_SHORT"),
    (REGISTER_NOT_LIVE, "REGISTER_NOT_LIVE"),
    (ACTION_OUT_OF_BOUNDS, "ACTION_OUT_OF_BOUNDS"),
    (REGISTER_ENDING, "REGISTER_ENDING"),
    (REGISTER_IN_USE, "REGISTER_IN_USE"),
    (DESIGNATION_SAME, "DESIGNATION_SAME"),
    (NO_END_DECIDED, "NO_END_DECIDED"),
    (EXPORT_NOT_SET, "EXPORT_NOT_SET"),
    (RESULT_NOT_EXPORTABLE, "RESULT_NOT_EXPORTABLE"),
    (RESULT_EXPORTED, "RESULT_EXPORTED"),
    (JOB_EXISTS, "JOB_EXISTS"),
    (JOBS_FULL, "JOBS_FULL"),
    (JOB_STATE, "JOB_STATE"),
    (NOT_RELAYER, "NOT_RELAYER"),
    (RELAYER_NOT_BOUND, "RELAYER_NOT_BOUND"),
    (ENTRY_PENDING, "ENTRY_PENDING"),
    (ENTRY_CLOSED, "ENTRY_CLOSED"),
    (ETH_FORMAT_UNKNOWN, "ETH_FORMAT_UNKNOWN"),
    (ETH_LINE_STATE, "ETH_LINE_STATE"),
    (RULE_VERSION_ORDER, "RULE_VERSION_ORDER"),
    (LEAD_TIME, "LEAD_TIME"),
    (ALREADY_SCHEDULED, "ALREADY_SCHEDULED"),
    (APPROVAL_INVALID, "APPROVAL_INVALID"),
    (CANCEL_TOO_LATE, "CANCEL_TOO_LATE"),
    (CID_FORM, "CID_FORM"),
    (MODEL_UNKNOWN, "MODEL_UNKNOWN"),
    (PROOF_KIND, "PROOF_KIND"),
    (SERVING_KEY, "SERVING_KEY"),
    (BOND_LOW, "BOND_LOW"),
    (PROVIDER_UNDERBONDED, "PROVIDER_UNDERBONDED"),
    (PROVIDER_EXITING, "PROVIDER_EXITING"),
    (WRONG_ASSET, "WRONG_ASSET"),
    (DEPOSIT_BOUNDS, "DEPOSIT_BOUNDS"),
    (BAD_EXPIRY, "BAD_EXPIRY"),
    (VOUCHER_KEYS, "VOUCHER_KEYS"),
    (INSUFFICIENT, "INSUFFICIENT"),
    (CHANNEL_STATE, "CHANNEL_STATE"),
    (BAD_VOUCHER_SIG, "BAD_VOUCHER_SIG"),
    (OVER_DEPOSIT, "OVER_DEPOSIT"),
    (KEY_REMOVED, "KEY_REMOVED"),
    (PAYER_CAP, "PAYER_CAP"),
    (VOUCHER_EARLY, "VOUCHER_EARLY"),
    (OFFER_NOT_MADE, "OFFER_NOT_MADE"),
    (PAY_KEY_OF_PROVIDER, "PAY_KEY_OF_PROVIDER"),
    (WINDOW_OPEN, "WINDOW_OPEN"),
    (WINDOW_CLOSED, "WINDOW_CLOSED"),
    (ANCHOR_EXISTS, "ANCHOR_EXISTS"),
    (REQUEST_EXISTS, "REQUEST_EXISTS"),
    (DEADLINE_PASSED, "DEADLINE_PASSED"),
    (BAD_PATH_OR_SIG, "BAD_PATH_OR_SIG"),
    (AUDIT_EXISTS, "AUDIT_EXISTS"),
    (ROUND_STATE, "ROUND_STATE"),
    (QUORUM, "QUORUM"),
    (CHALLENGE_LATE, "CHALLENGE_LATE"),
    (NOT_PROVABLE, "NOT_PROVABLE"),
    (NOT_EQUIVOCATION, "NOT_EQUIVOCATION"),
    (FAULT_EXISTS, "FAULT_EXISTS"),
    (COMMITMENT_STATE, "COMMITMENT_STATE"),
    (AUDITOR_REP, "AUDITOR_REP"),
    (COMMIT_INDEX, "COMMIT_INDEX"),
    (TOO_FEW_AUDITORS, "TOO_FEW_AUDITORS"),
    (TOO_MANY_PENDING, "TOO_MANY_PENDING"),
    (WITHDRAW_PENDING, "WITHDRAW_PENDING"),
    (DEPOSIT_STATE, "DEPOSIT_STATE"),
    (TICKET_LOSES, "TICKET_LOSES"),
    (TICKET_USED, "TICKET_USED"),
    (TICKET_EXPIRED, "TICKET_EXPIRED"),
    (STATUS, "STATUS"),
    (NOT_DAEMON, "NOT_DAEMON"),
    (FOUNDER_SIGNATURE, "FOUNDER_SIGNATURE"),
    (SETTINGS, "SETTINGS"),
    (CHARTER_HASH, "CHARTER_HASH"),
    (PROTECTED_FIELD, "PROTECTED_FIELD"),
    (CONSTITUTION_BAR, "CONSTITUTION_BAR"),
    (CHAMPION_TERM_FROZEN, "CHAMPION_TERM_FROZEN"),
    (DORMANT, "DORMANT"),
    (RECUSAL, "RECUSAL"),
    (NOT_DRAWN, "NOT_DRAWN"),
    (COMMIT_MISSING, "COMMIT_MISSING"),
    (SCHEMA, "SCHEMA"),
    (KIND_LIMIT, "KIND_LIMIT"),
    (DAILY_TOTAL, "DAILY_TOTAL"),
    (MEMORY_ROOT, "MEMORY_ROOT"),
    (CYCLE, "CYCLE"),
    (POOL_TOO_SMALL, "POOL_TOO_SMALL"),
    (ATTESTATION, "ATTESTATION"),
    (MANDATE, "MANDATE"),
    (NOT_VOTER, "NOT_VOTER"),
    (VOTE_CLOSED, "VOTE_CLOSED"),
    (LIMITED_KEY, "LIMITED_KEY"),
    (SELF_PAY, "SELF_PAY"),
    (KIND_PAUSED, "KIND_PAUSED"),
    (FREEZE_VOIDED, "FREEZE_VOIDED"),
    (RECIPIENT, "RECIPIENT"),
    (CHAMPION_FROZEN, "CHAMPION_FROZEN"),
    (CONSENT, "CONSENT"),
    (DAILY_OUT, "DAILY_OUT"),
    (STORE_GAP, "STORE_GAP"),
    (STORE_VERSION, "STORE_VERSION"),
    (STORE_FLAG, "STORE_FLAG"),
    (CHAMPION_PAUSED, "CHAMPION_PAUSED"),
    (NOT_FOUNDER, "NOT_FOUNDER"),
    (CHAMPION_SIGNER, "CHAMPION_SIGNER"),
    (CHAMPION_WALLET, "CHAMPION_WALLET"),
    (FOUNDER_MERGE, "FOUNDER_MERGE"),
    (CHAMPION_MERGED, "CHAMPION_MERGED"),
    (CHAMPION_RELEASED, "CHAMPION_RELEASED"),
    (NOT_RELEASED, "NOT_RELEASED"),
    (TERM_CLOSED, "TERM_CLOSED"),
    (LIST_SENDER, "LIST_SENDER"),
    (LIST_SENT, "LIST_SENT"),
    (SIGNED_BEFORE_KEYS, "SIGNED_BEFORE_KEYS"),
    (LINE_CLOSED, "LINE_CLOSED"),
    (BRIDGE_CAP, "BRIDGE_CAP"),
    (BELOW_MINIMUM, "BELOW_MINIMUM"),
    (WRONG_LINE_KIND, "WRONG_LINE_KIND"),
    (NOT_EXPIRED, "NOT_EXPIRED"),
    (LINE_INVALID, "LINE_INVALID"),
    (CONTRACT_NOT_LIVE, "CONTRACT_NOT_LIVE"),
    (MOVE_PENDING, "MOVE_PENDING"),
    (NO_MOVE_WAITING, "NO_MOVE_WAITING"),
    (HANDOVER_PENDING, "HANDOVER_PENDING"),
    (ASSET_KIND, "ASSET_KIND"),
    (SUPPLY_CAP, "SUPPLY_CAP"),
    (ASSET_RECIPIENT_NOT_BOUND, "ASSET_RECIPIENT_NOT_BOUND"),
    (COLLECTION_LOCKED, "COLLECTION_LOCKED"),
    (INSUFFICIENT_HOLDING, "INSUFFICIENT_HOLDING"),
    (SELF_FILL, "SELF_FILL"),
    (NFT_SELF_TRANSFER, "NFT_SELF_TRANSFER"),
    (ORDER_CURRENCY, "ORDER_CURRENCY"),
    (ORDER_QUANTITY, "ORDER_QUANTITY"),
    (TEST_ASSET, "TEST_ASSET"),
    (WORK_NOT_OPEN, "WORK_NOT_OPEN"),
    (WORK_RETIRED, "WORK_RETIRED"),
    (POWER_NOT_HELD, "POWER_NOT_HELD"),
    (COVENANT_BANNED, "COVENANT_BANNED"),
    (CLASS_CLOSED, "CLASS_CLOSED"),
    (MINT_WINDOW, "MINT_WINDOW"),
    (MINT_BY_SALE, "MINT_BY_SALE"),
    (PRICE_MISMATCH, "PRICE_MISMATCH"),
    (UNIT_BOUND, "UNIT_BOUND"),
    (GIFT_NOT_ALLOWED, "GIFT_NOT_ALLOWED"),
    (UNIT_STATE, "UNIT_STATE"),
    (RECEIPT_LIMIT, "RECEIPT_LIMIT"),
    (ORIGINAL_USED, "ORIGINAL_USED"),
    (CLASS_RULE, "CLASS_RULE"),
    (MINT_NOT_AUTHORIZED, "MINT_NOT_AUTHORIZED"),
    (ACT_NOT_PENDING, "ACT_NOT_PENDING"),
    (CANCEL_SAME_WALLET, "CANCEL_SAME_WALLET"),
    (OFFER_NOT_READY, "OFFER_NOT_READY"),
    (FLOOR_UNMET, "FLOOR_UNMET"),
    (RECEIPT_EXPIRED, "RECEIPT_EXPIRED"),
    (DRAFT_EXPIRED, "DRAFT_EXPIRED"),
    (SPLIT_UNSIGNED, "SPLIT_UNSIGNED"),
    (ORDER_DEAD, "ORDER_DEAD"),
    (ORDER_NOT_STARTED, "ORDER_NOT_STARTED"),
    (ORDER_PRIVATE, "ORDER_PRIVATE"),
    (SALE_UNDER_GIFT, "SALE_UNDER_GIFT"),
    (FILL_LIMIT, "FILL_LIMIT"),
    (BATCH_EMPTY, "BATCH_EMPTY"),
    (AUCTION_TIME, "AUCTION_TIME"),
    (BID_TOO_LOW, "BID_TOO_LOW"),
    (SALE_HORIZON, "SALE_HORIZON"),
    (RESALE_NOT_LOWER, "RESALE_NOT_LOWER"),
    (RESALE_SIGNERS, "RESALE_SIGNERS"),
    (SALE_OPEN, "SALE_OPEN"),
    (MAKER_KEEP, "MAKER_KEEP"),
    (SWAP_NOT_ALLOWED, "SWAP_NOT_ALLOWED"),
    (SEALED_PHASE, "SEALED_PHASE"),
    (SEALED_OPENING, "SEALED_OPENING"),
    (SEALED_DEPOSIT, "SEALED_DEPOSIT"),
    (BID_EXISTS, "BID_EXISTS"),
    (NO_MATCH, "NO_MATCH"),
    (BASIS_FLOOR, "BASIS_FLOOR"),
    (FILL_SHAPE, "FILL_SHAPE"),
    (ANY_UNIT_FROZEN, "ANY_UNIT_FROZEN"),
    (FILL_HELD, "FILL_HELD"),
    (MODE_RULE, "MODE_RULE"),
    (OFFER_EARLY, "OFFER_EARLY"),
    (VERSION_RANGE, "VERSION_RANGE"),
    (MACHINE_RULE, "MACHINE_RULE"),
    (STATE_MISMATCH, "STATE_MISMATCH"),
    (TRIGGER_UNMET, "TRIGGER_UNMET"),
    (DRAFT_ORDER, "DRAFT_ORDER"),
    (BLOB_PROOF, "BLOB_PROOF"),
    (BLOB_RETIRED, "BLOB_RETIRED"),
    (BLOB_INCOMPLETE, "BLOB_INCOMPLETE"),
    (SCRIPT_RULE, "SCRIPT_RULE"),
    (SEED_TERMS, "SEED_TERMS"),
    (SEED_NOT_READY, "SEED_NOT_READY"),
    (SEED_PENDING, "SEED_PENDING"),
    (ENDOW_DRAWER, "ENDOW_DRAWER"),
    (ENDOW_BOUND, "ENDOW_BOUND"),
    (ATTEST_DUPLICATE, "ATTEST_DUPLICATE"),
    (ATTEST_LIST_FULL, "ATTEST_LIST_FULL"),
    (ATTEST_SLOT, "ATTEST_SLOT"),
    (ATTEST_OUTRANKED, "ATTEST_OUTRANKED"),
    (ATTEST_FIXED, "ATTEST_FIXED"),
    (ATTEST_LANE, "ATTEST_LANE"),
    (CLAIM_NOT_ALLOWED, "CLAIM_NOT_ALLOWED"),
    (ATTEST_DEAD, "ATTEST_DEAD"),
    (RIGHT_NOT_GRANTABLE, "RIGHT_NOT_GRANTABLE"),
    (RIGHT_TAKEN, "RIGHT_TAKEN"),
    (NFT_GRANT_LIMIT, "NFT_GRANT_LIMIT"),
    (GRANT_FIXED, "GRANT_FIXED"),
    (HOLD_LIMIT, "HOLD_LIMIT"),
    (HOLD_FIXED, "HOLD_FIXED"),
    (VOTE_ASSIGNED, "VOTE_ASSIGNED"),
    (CHILD_GRANTED, "CHILD_GRANTED"),
    (TERM_RANGE, "TERM_RANGE"),
    (BIND_GATE, "BIND_GATE"),
    (BIND_CAP, "BIND_CAP"),
    (CHILD_MUTABLE, "CHILD_MUTABLE"),
    (BIND_MOVE, "BIND_MOVE"),
    (VAULT_FULL, "VAULT_FULL"),
    (VAULT_DEPTH, "VAULT_DEPTH"),
    (VAULT_ENTRY, "VAULT_ENTRY"),
    (NOT_VAULTABLE, "NOT_VAULTABLE"),
    (VAULT_NOT_EMPTY, "VAULT_NOT_EMPTY"),
    (SLOT_RULE, "SLOT_RULE"),
    (RECIPE_RULE, "RECIPE_RULE"),
    (RECIPE_CLOSED, "RECIPE_CLOSED"),
    (RECIPE_SAME_WORK, "RECIPE_SAME_WORK"),
    (CITE_LICENSE, "CITE_LICENSE"),
    (DERIVE_SHARE, "DERIVE_SHARE"),
    (RELEASE_PENDING, "RELEASE_PENDING"),
    (CHILD_BOUND, "CHILD_BOUND"),
    (BOUND_NO_HOLD, "BOUND_NO_HOLD"),
    (DRAFT_FIXED, "DRAFT_FIXED"),
    (GATE_OPEN, "GATE_OPEN"),
    (POT_CLOSED, "POT_CLOSED"),
    (POT_ASSET, "POT_ASSET"),
    (POT_SMALL, "POT_SMALL"),
    (POT_NO_HOLDERS, "POT_NO_HOLDERS"),
    (POT_INDEX_FULL, "POT_INDEX_FULL"),
    (POT_EXPORT, "POT_EXPORT"),
    (LIEN_STATE, "LIEN_STATE"),
    (LIEN_UNIT, "LIEN_UNIT"),
    (LIEN_TERM, "LIEN_TERM"),
    (LIEN_RIGHT, "LIEN_RIGHT"),
    (LIEN_FLOOR, "LIEN_FLOOR"),
    (APPROVAL_PENDING, "APPROVAL_PENDING"),
    (APPROVAL_NOT_NEEDED, "APPROVAL_NOT_NEEDED"),
    (POT_LOT, "POT_LOT"),
    (LIEN_BINDING, "LIEN_BINDING"),
    (LIEN_TEST_WORK, "LIEN_TEST_WORK"),
    (LIEN_PAY, "LIEN_PAY"),
    (BRIDGE_NOT_OPEN, "BRIDGE_NOT_OPEN"),
    (EXPORT_FORBIDDEN, "EXPORT_FORBIDDEN"),
    (NOT_EXPORTABLE, "NOT_EXPORTABLE"),
    (TRANSIT_OPEN, "TRANSIT_OPEN"),
    (RETURN_BASIS_FLOOR, "RETURN_BASIS_FLOOR"),
    (ARRIVAL_UNBACKED, "ARRIVAL_UNBACKED"),
    (SET_APPROVAL, "SET_APPROVAL"),
    (SET_SHAPE, "SET_SHAPE"),
    (NO_TWIN, "NO_TWIN"),
    (SEAL_STATE, "SEAL_STATE"),
    (CUSTODY_TERM, "CUSTODY_TERM"),
    (CLASS_ASSET, "CLASS_ASSET"),
    (SEAL_NOT_DUE, "SEAL_NOT_DUE"),
    (SEAL_MISMATCH, "SEAL_MISMATCH"),
    (ASSET_NOT_POOLABLE, "ASSET_NOT_POOLABLE"),
    (SLIPPAGE, "SLIPPAGE"),
    (LIQUIDITY_TOO_LOW, "LIQUIDITY_TOO_LOW"),
    (ASSET_NOT_IN_POOL, "ASSET_NOT_IN_POOL"),
    (TEST_POOL, "TEST_POOL"),
    (SWAP_HELD, "SWAP_HELD"),
    (FEATURE_OFF, "FEATURE_OFF"),
    (PARTY_RULE, "PARTY_RULE"),
    (WORK_AUTH_KIND, "WORK_AUTH_KIND"),
    (AUTH_SPENT, "AUTH_SPENT"),
    (AUTH_NO, "AUTH_NO"),
    (STATE_BLOCKS, "STATE_BLOCKS"),
    (NOT_LIVE, "NOT_LIVE"),
    (SEATS_FULL, "SEATS_FULL"),
    (BALLOT_STATE, "BALLOT_STATE"),
    (WRITE_RULE, "WRITE_RULE"),
    (FIELD_STALE, "FIELD_STALE"),
    (TERM_RULE, "TERM_RULE"),
    (EMISSION_FULL, "EMISSION_FULL"),
    (EARN_RULE, "EARN_RULE"),
    (EARN_TAKEN, "EARN_TAKEN"),
    (RULE_RATCHET, "RULE_RATCHET"),
    (TERM_ENDED, "TERM_ENDED"),
    (ROLE_RULE, "ROLE_RULE"),
    (ASSET_RETIRED, "ASSET_RETIRED"),
    (NO_REACH, "NO_REACH"),
    (COURT_MAY, "COURT_MAY"),
    (UNDER_STOP, "UNDER_STOP"),
    (ANCHORED, "ANCHORED"),
    (ISSUE_PAUSED, "ISSUE_PAUSED"),
    (REFUND_UNFUNDED, "REFUND_UNFUNDED"),
    (STOP_TERM, "STOP_TERM"),
    (FREEZE_GAP, "FREEZE_GAP"),
    (OUT_OF_REACH, "OUT_OF_REACH"),
    (HOLDER_CHANGED, "HOLDER_CHANGED"),
    (NOT_STOPPED, "NOT_STOPPED"),
    (RECOVER_WAIT, "RECOVER_WAIT"),
    (REVOKE_WINDOW, "REVOKE_WINDOW"),
    (NOT_NARROWER, "NOT_NARROWER"),
    (REACH_SHAPE, "REACH_SHAPE"),
    (STOP_LIVE, "STOP_LIVE"),
    (NARROWING_PENDING, "NARROWING_PENDING"),
    (TAKE_OPEN, "TAKE_OPEN"),
    (REFUND_ORDER, "REFUND_ORDER"),
    (TAKE_TERMS, "TAKE_TERMS"),
    (CUT_TIME, "CUT_TIME"),
    (TAKE_SIZE, "TAKE_SIZE"),
    (ENTRY_COUNT, "ENTRY_COUNT"),
    (ACCOUNT_EXISTS, "ACCOUNT_EXISTS"),
    (ACCOUNT_RULE, "ACCOUNT_RULE"),
    (ACCOUNT_ASSET, "ACCOUNT_ASSET"),
    (ACCOUNT_PAUSED, "ACCOUNT_PAUSED"),
    (ACCOUNT_SHORT, "ACCOUNT_SHORT"),
    (ORDER_MISSING, "ORDER_MISSING"),
    (COURT_LIMIT, "COURT_LIMIT"),
    (ORDER_PLACED, "ORDER_PLACED"),
    (DRAW_STATE, "DRAW_STATE"),
    (DRAW_LIMIT, "DRAW_LIMIT"),
    (REDEEM_EARLY, "REDEEM_EARLY"),
    (ESCROW_STATUS, "ESCROW_STATUS"),
    (ESCROW_CONDITION, "ESCROW_CONDITION"),
    (ESCROW_REFUNDING, "ESCROW_REFUNDING"),
    (ISSUE_ESCROW_NOT_DUE, "ISSUE_ESCROW_NOT_DUE"),
    (ESCROW_COVER, "ESCROW_COVER"),
    (ESCROW_RAISE, "ESCROW_RAISE"),
    (ESCROW_ISSUE, "ESCROW_ISSUE"),
    (ORDER_NOT_DUE, "ORDER_NOT_DUE"),
    (HOLDER_LIMIT, "HOLDER_LIMIT"),
    (HOLDING_LIMIT, "HOLDING_LIMIT"),
    (MINT_LIMIT, "MINT_LIMIT"),
    (CONTROL_THRESHOLD, "CONTROL_THRESHOLD"),
    (LIEN_RANK, "LIEN_RANK"),
    (DATES_FEEDER, "DATES_FEEDER"),
    (CATEGORY_LIMIT, "CATEGORY_LIMIT"),
    (LIEN_SALE, "LIEN_SALE"),
    (LIEN_RESERVE, "LIEN_RESERVE"),
    (REFUND_KEPT, "REFUND_KEPT"),
    (STAKE_AMOUNT, "STAKE_AMOUNT"),
    (INVARIANT, "INVARIANT"),
    (SYSTEM_OVERFLOW, "SYSTEM_OVERFLOW"),
    (MISSING_STATE, "MISSING_STATE"),
    (CONSERVATION, "CONSERVATION"),
];

/// The registry name of a code, for logs. Not consensus.
pub fn name(code: u16) -> &'static str {
    REGISTRY.binary_search_by_key(&code, |(c, _)| *c).map(|i| REGISTRY[i].1).unwrap_or("UNNAMED")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_layout() {
        // P40 §2.6: body field 7 is 0x0007_0000; header field 3 is 0x0103_0000;
        // the signature list's first entry is 0x0200_0001.
        assert_eq!(Reject::field(FIELD_RULE, 7, 0).detail, 0x0007_0000);
        assert_eq!(Reject::header(HEADER_RULE, 3).detail, 0x0103_0000);
        assert_eq!(Reject::signatures(SIGNATURE_LIST, 1).detail, 0x0200_0001);
        assert_eq!(Reject::field(FIELD_BOUND, 5, 2).detail, 0x0005_0002);
    }

    #[test]
    fn the_award_operations_refusals_are_inadmissible() {
        use crate::ops::code::{AWARD_CLAIM, AWARD_DELIVERY_SET, BALANCE_TRANSFER, IDENTITY_CREATE, PENDING_CLAIM};
        // 1.13: 0x2907 is step 9's for any operation; 0x2101 for an address
        // account's three operations, a handler's failure for
        // IDENTITY_CREATE.
        assert!(is_inadmissible(CLAIM_CREDITS_EXCEEDED));
        for op in [PENDING_CLAIM, AWARD_DELIVERY_SET, AWARD_CLAIM] {
            assert!(is_inadmissible_for(op, ADDRESS_BOUND), "0x{op:04X}");
        }
        assert!(!is_inadmissible_for(IDENTITY_CREATE, ADDRESS_BOUND));
        // An award operation's handler fails only with 0x1009, so its
        // 0x210C and AWARD_CLAIM's 0x1007 are step 9's; a transfer's 0x1007
        // is its handler's.
        assert!(is_inadmissible_for(AWARD_CLAIM, INSUFFICIENT_BALANCE));
        assert!(!is_inadmissible_for(BALANCE_TRANSFER, INSUFFICIENT_BALANCE));
        assert!(is_inadmissible_for(AWARD_CLAIM, MERGED) && is_inadmissible_for(AWARD_DELIVERY_SET, MERGED));
        assert!(!is_inadmissible_for(AWARD_CLAIM, WORK_EXHAUSTED));
    }

    #[test]
    fn registry_is_ascending_and_unique() {
        assert_eq!(name(0x343A), "RESALE_NOT_LOWER");
        assert_eq!(name(0x343C), "RESALE_SIGNERS");
        assert_eq!(name(0x3481), "VAULT_NOT_EMPTY");
        assert_eq!(name(0x3483), "RECIPE_RULE");
        assert_eq!(name(0x3484), "RECIPE_CLOSED");
        assert_eq!(name(0x3485), "RECIPE_SAME_WORK");
        assert_eq!(name(0x3486), "CITE_LICENSE");
        assert_eq!(name(0x3487), "DERIVE_SHARE");
        assert_eq!(name(0x348E), "DRAFT_FIXED");
        // 215: rule version 2's 0x2C1C to 0x2C1F; 217
        // at draft B, with 0x2C27 GENESIS_FILES and 0x2C28 AUTH_REF_BLOCK;
        // 229 with rule version 5's 0x0418 to 0x0423; 236 with rule version
        // 6's 0x210D IMPORT_RUNNING (P61 1.14) and its other six,
        // 0x210E-0x2111, 0x2120 and 0x2121; 237 with 0x2112 REMOVE_NOT_SELF; 244 with rule version 7's seven
        // (P61 1.15, 1.16): 0x2507 and 0x2617-0x261C; 264 with the pTDH row's twenty, 0x2801-0x2814 (P65
        // section 10); 267 with rule version 8's handle limits, 0x2130-0x2132
        // (P61), each a handler's failure, charged; 272 with rule version 9's
        // 0x0215 to 0x0218 and 0x2212 (passkeys and wallet rules,
        // the reference); 275 with the identity extras' 0x2122
        // NOT_MANAGER, 0x2123 DELEGATION_TERM and 0x2124 PRIMARY_NOT_BOUND;
        // 278 with the identity merges' three, 0x2113-0x2115 (P61, rule
        // version 10); 281 with the AI row's three, 0x3008, 0x3043 and 0x305C
        // (P61 1.17); 282 with 0x2118 MERGE_TDH_LENT, IDENTITY_MERGE's
        // handler check 8 with P65's row; 289 with escrow's seven,
        // 0x2B01-0x2B07, each a handler's; 290 with held transfers' 0x290E
        // SIGNED_BEFORE_HOLD (P61 "Held transfers from addresses: rule version
        // 11"); 292 with the identity control rule's 0x2116 NOT_SENIOR and
        // 0x2117 CHANGE_LIMIT; 293 with 0x0219 WALLET_POLICY_UNREADABLE
        // (`wallet_record`), the model list adding none; 297 with rule version
        // 12's created assets' four, 0x290D, 0x3401, 0x3402 and 0x340E
        // (catalogue F.7); 312 with the 6529 NFT's fifteen (catalogue NF1.9);
        // 315 with its held sends' 0x341B and 0x3423 and WORK_CREATE's 0x3425;
        // 316 with rule version 12's 0x2213 SEAT_NEEDS_POLICY, a handler's
        // failure, charged; 317 with its 0x2C29 AUTH_KEY_FENCED, an AUTH
        // check's; 325 with rule version 13's eight, 0x0424-0x042A and
        // 0x2D40 (P61 "Ethereum input", "Reading Ethereum by proof"); 332
        // with the market's seven (catalogue NF2.9 and FILL_HELD); 335 with
        // proposal actions' 0x2215 APPROVAL_FORM, 0x2217 KEY_IN_USE and
        // 0x2D09 ACTION_OUT_OF_BOUNDS (rule version 15, proposed); 342 with
        // 6529 AI's paid channels' seven, 0x3016, 0x3021-0x3023 and
        // 0x3027-0x3029 (rule version 15, proposed); 347 with delayed large
        // payments' five, 0x042F-0x0433 (P61, rule version 17); 359
        // with the champions' twelve, 0x3140, 0x3143, 0x3144, 0x314A-0x314C
        // and 0x3150-0x3155 (rule version 17); 360 with champion
        // key creation's CHAMPION_RELEASED, 0x3156 (rule version 18,
        // proposed); 362 with the term key's grant's NOT_RELEASED and
        // TERM_CLOSED, 0x3157 and 0x3158 (rule version 18, proposed); 363
        // with step 9's 0x315B SIGNED_BEFORE_KEYS (rule version 18,
        // proposed); 365 with CHAMPION_LIST's LIST_SENDER and LIST_SENT,
        // 0x3159 and 0x315A (rule version 18, proposed); 366 with submission
        // edits' 0x261E EDIT_WINDOW_CLOSED (rule version 17), a
        // handler's failure, charged; 369 with messaging devices' three,
        // 0x2230-0x2232 (rule version 18, proposed); 387 with private
        // groups' eighteen, 0x2510-0x2521 (rule version 18); 400 with the
        // listed contracts', the outbox's and the bridge's thirteen,
        // 0x042B-0x042E, 0x2D01, 0x2D08, 0x2D41, 0x3301-0x3305 and 0x3307
        // (rule version 18, proposed); 410 with the decision export's and
        // the delivery jobs' ten, 0x2D0E-0x2D17 (P61 1.31, rule version 18,
        // proposed); 411 with contract wallets' approvals' 0x2125
        // APPROVER_NOT_COUNTED (rule version 18, proposed); 414 with its
        // one-way signing's 0x021A KEY_ON_APPROVAL_WALLET, 0x021B
        // APPROVAL_ON_KEY_WALLET and 0x2128 APPROVER_SIGNS_BY_KEY.
        // Curation adds CURATION_CLOSED. Content changes add five more.
        // Six more codes cover pools and four cover delegates. NETWORK adds three.
        // Rule version 20 names another 196 results. Rule 21 adds HANDLE_LEVEL_LOW.
        assert_eq!(REGISTRY.len(), 522 + 196 + 1);
        assert_eq!(name(0x2133), "HANDLE_LEVEL_LOW");
        assert!(![APPROVAL_SIGNERS, APPROVAL_NOT_OWN, DESIGNATION_SAME].into_iter().any(is_inadmissible));
        assert_eq!((name(0x2214), name(0x2216)), ("APPROVAL_SIGNERS", "APPROVAL_NOT_OWN"));
        assert_eq!(name(0x2D0C), "DESIGNATION_SAME");
        assert!(is_inadmissible(KEY_ON_APPROVAL_WALLET) && is_inadmissible(APPROVAL_ON_KEY_WALLET));
        assert_eq!((name(0x021A), name(0x021B)), ("KEY_ON_APPROVAL_WALLET", "APPROVAL_ON_KEY_WALLET"));
        assert!(!is_inadmissible(APPROVER_SIGNS_BY_KEY) && name(0x2128) == "APPROVER_SIGNS_BY_KEY");
        assert!(!is_inadmissible(CURATION_CLOSED) && name(0x2508) == "CURATION_CLOSED");
        let step_9 = [CHAMPION_FROZEN, CHAMPION_PAUSED, DAILY_OUT, CHAMPION_SIGNER, SIGNED_BEFORE_KEYS];
        assert!(step_9.iter().all(|c| is_inadmissible(*c)));
        let handlers = [
            CONSENT,
            STORE_GAP,
            STORE_VERSION,
            STORE_FLAG,
            NOT_FOUNDER,
            CHAMPION_WALLET,
            FOUNDER_MERGE,
            CHAMPION_MERGED,
            CHAMPION_RELEASED,
            NOT_RELEASED,
            TERM_CLOSED,
            LIST_SENDER,
            LIST_SENT,
        ];
        assert!(handlers.iter().all(|c| !is_inadmissible(*c) && name(*c) != "UNNAMED"));
        assert_eq!((name(0x3154), name(0x3155)), ("FOUNDER_MERGE", "CHAMPION_MERGED"));
        assert_eq!((name(0x3157), name(0x3158)), ("NOT_RELEASED", "TERM_CLOSED"));
        assert_eq!((name(0x3156), name(0x3159)), ("CHAMPION_RELEASED", "LIST_SENDER"));
        assert_eq!((name(0x315A), name(0x315B)), ("LIST_SENT", "SIGNED_BEFORE_KEYS"));
        assert!(is_inadmissible(WALLET_POLICY_UNREADABLE));
        assert_eq!(name(0x0219), "WALLET_POLICY_UNREADABLE");
        assert!(!is_inadmissible(EDIT_WINDOW_CLOSED));
        assert!(
            !is_inadmissible(HANDLE_TOO_SHORT)
                && !is_inadmissible(HANDLE_CLAIM_WAIT)
                && !is_inadmissible(HANDLE_TDH_LOW)
                && !is_inadmissible(HANDLE_LEVEL_LOW)
        );
        assert!(!is_inadmissible(NOT_MANAGER) && name(0x2122) == "NOT_MANAGER");
        assert_eq!((name(0x2123), name(0x2124)), ("DELEGATION_TERM", "PRIMARY_NOT_BOUND"));
        assert!(!is_inadmissible(DELEGATION_TERM) && !is_inadmissible(PRIMARY_NOT_BOUND));
        assert!(
            is_inadmissible(MERGE_NOT_ALL_SIGNED)
                && !is_inadmissible(MERGE_OVER_CAP)
                && !is_inadmissible(MERGE_RUNNING)
        );
        assert_eq!(
            (name(0x2113), name(0x2114), name(0x2115)),
            ("MERGE_OVER_CAP", "MERGE_RUNNING", "MERGE_NOT_ALL_SIGNED")
        );
        assert!(!is_inadmissible(MERGE_TDH_LENT) && name(0x2118) == "MERGE_TDH_LENT");
        assert!((ESCROW_TERMINAL..=ESCROW_ASSET_RETIRED).all(|c| !is_inadmissible(c) && name(c) != "UNNAMED"));
        assert!(is_inadmissible(SIGNED_BEFORE_HOLD));
        assert_eq!(name(0x290E), "SIGNED_BEFORE_HOLD");
        assert!(!is_inadmissible(NOT_SENIOR) && !is_inadmissible(CHANGE_LIMIT));
        assert!(!is_inadmissible(SEAT_NEEDS_POLICY));
        assert_eq!(name(0x2213), "SEAT_NEEDS_POLICY");
        assert!(is_inadmissible(WAVES_IMPORT_RUNNING) && !is_inadmissible(VOTES_REDUCING));
        assert_eq!((name(0x2507), name(0x261C)), ("WAVES_IMPORT_RUNNING", "VOTES_REDUCING"));
        assert!(is_inadmissible(IMPORT_RUNNING) && !is_inadmissible(REJOIN_WAIT) && !is_inadmissible(LAST_WALLET));
        assert!(!is_inadmissible(REMOVE_NOT_SELF) && !is_inadmissible(NOT_IN_IDENTITY));
        assert!(REGISTRY.windows(2).all(|w| w[0].0 < w[1].0));
        let names: std::collections::BTreeSet<_> = REGISTRY.iter().map(|(_, n)| n).collect();
        assert_eq!(names.len(), REGISTRY.len());
        assert_eq!(name(0x9999), "UNNAMED");
        // 2.8's header codes, 0x0416 under the registry's name.
        assert_eq!((name(HEADER_FIELD_RULE), name(EXECUTION_MISMATCH)), ("HEADER_FIELD", "EXECUTION_MISMATCH"));
        assert_eq!((HEADER_FIELD_RULE, EXECUTION_MISMATCH, HEADER_FIELD), (0x0416, 0x0417, 0x100));
    }

    /// The assigned result names in the reference, plus the historical
    /// grant name. Each line has four uppercase hex digits, one space,
    /// the canonical label and a line feed, in numeric order.
    #[test]
    fn every_number_keeps_its_canonical_name() {
        use sha2::{Digest, Sha256};

        let mut previous = Sha256::new();
        let mut digest = Sha256::new();
        for &(code, label) in &REGISTRY {
            assert_eq!(name(code), label, "0x{code:04X}");
            let line = format!("{code:04X} {label}\n");
            if code != 0x2133 {
                previous.update(&line);
            }
            digest.update(line);
        }
        // Rule 21 adds only HANDLE_LEVEL_LOW. Keep every prior spelling pinned.
        assert_eq!(
            format!("{:x}", previous.finalize()),
            "9292f2e7b1de0b48fc7aafb105ee8e0424be2426b59a072dd2fe1958bd9cbb47"
        );
        assert_eq!(
            format!("{:x}", digest.finalize()),
            "857fad10695f4f1843d6391d6d0a7abb962e29c252ad9fdc3bb1be71e25f3801"
        );
        for (code, label) in [
            (0x2306, "GRANT_DELAY_REQUIRED"),
            (0x2601, "RESULT_PENDING"),
            (0x2B04, "ESCROW_NOT_DUE"),
            (0x2C10, "AUTH_KIND"),
            (0x3108, "CHAMPION_TERM_FROZEN"),
            (0x3140, "CHAMPION_FROZEN"),
            (0x3803, "WORK_AUTH_KIND"),
            (0x388E, "ISSUE_ESCROW_NOT_DUE"),
        ] {
            assert_eq!(name(code), label);
        }
    }

    /// Naming a result does not move a check between admission and the
    /// handler. Keep the expected numbers independent of the names. The
    /// helpers classify results, they do not admit an operation or key.
    #[test]
    fn every_named_result_keeps_its_admission_class() {
        let step_nine = [
            0x042F, 0x0430, 0x0431, 0x0432, 0x0433, 0x2109, 0x210B, 0x210D, 0x2115, 0x2217, 0x2507, 0x251B, 0x251C,
            0x251D, 0x2521, 0x2811, 0x2903, 0x2907, 0x290E, 0x3140, 0x3144, 0x3150, 0x3152, 0x315B,
        ];
        for (version, count) in [(19, 213), (20, 308), (21, 308)] {
            let profile = crate::versions::definition(version).unwrap();
            assert_eq!(profile.ops.len(), count);
            assert!(profile.key_types.contains(&4));
            for &(code, label) in &REGISTRY {
                let common = (0x0100..=0x03FF).contains(&code) || step_nine.contains(&code);
                assert_eq!(is_inadmissible(code), common, "{label}");
                for &(op, _) in &profile.ops {
                    let free = common
                        || match op {
                            0x0113 => code == 0x2212,                           // Identity merge
                            0x0512 => code != 0,                                // Epoch proposal
                            0x0903 => code == 0x2101,                           // Pending claim
                            0x0904 => matches!(code, 0x2101 | 0x210C),          // Award delivery
                            0x0905 => matches!(code, 0x1007 | 0x2101 | 0x210C), // Award claim
                            0x0D0B => matches!(code, 0x1002 | 0x2D13..=0x2D15), // Delivery fee claim
                            _ => false,
                        };
                    assert_eq!(is_inadmissible_for(op, code), free, "rule {version}, op {op:04X}, {label}");
                    for &key in &profile.key_types {
                        let signed = free || (key == 4 && code != 0);
                        assert_eq!(
                            is_inadmissible_signed(op, key, code),
                            signed,
                            "rule {version}, op {op:04X}, key {key}, {label}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn classes() {
        assert!(is_inadmissible(MALFORMED) && is_inadmissible(NONCE) && is_inadmissible(BLOCK_LIMIT));
        assert!(!is_inadmissible(OK) && !is_inadmissible(STALE_VERSION) && !is_inadmissible(SELF_TRANSFER));
        assert_eq!(name(0x2702), "OVER_RATING_BUDGET");
        // CHAIN-SPEC's additions are inadmissible or handler codes by their
        // range, as P40's are.
        assert!(is_inadmissible(SIGNER_THRESHOLD) && !is_inadmissible(MEMBER_UNPROVEN));
        // PENDING_CLAIM's step-9 codes are inadmissible; 0x2101 only there.
        assert!(is_inadmissible(NOT_PENDING_RECIPIENT));
        assert!(!is_inadmissible(ADDRESS_BOUND));
        assert!(is_inadmissible_for(crate::ops::code::PENDING_CLAIM, ADDRESS_BOUND));
        assert!(!is_inadmissible_for(crate::ops::code::IDENTITY_CREATE, ADDRESS_BOUND));
        assert!(is_inadmissible_for(crate::ops::code::PENDING_CLAIM, NOT_PENDING_RECIPIENT));
        // The ruling of 2026-11-08: 0x2108 keeps P40's name.
        assert_eq!(
            (name(0x2108), name(0x2109), name(0x210A)),
            ("ANCHOR_NOT_BOUND", "IDENTITY_HELD", "TDH_NOT_APPLIED")
        );
        // CHAIN-SPEC 5.7's: two step-9 refusals, and MERGED, which a
        // handler also gives.
        assert_eq!((name(0x210B), name(0x210C)), ("KEEP_CLOSED", "MERGED"));
        assert!(is_inadmissible(IDENTITY_HELD) && is_inadmissible(KEEP_CLOSED) && !is_inadmissible(MERGED));
        assert_eq!(name(0x210D), "IMPORT_RUNNING");
        assert!(is_inadmissible(IMPORT_RUNNING));
        assert_eq!(name(0x020A), "PRINCIPAL_RECONCILING");
        assert_eq!(name(0x220D), "RULE_NOT_MET");
        // CHAIN-SPEC names 0x220C apart from P40's 0x2E04.
        assert_eq!((name(0x220C), name(0x2E04)), ("PROPOSAL_APPROVAL_INVALID", "APPROVAL_INVALID"));
        assert_eq!((name(0x220E), name(0x220F)), ("MEMBER_NOT_BOUND", "RECOVERY_PENDING"));
        assert_eq!((name(0x0213), name(0x2210)), ("TIP_NEEDS_MONEY", "POLICY_NOT_DIRECT"));
        assert!(is_inadmissible(TIP_NEEDS_MONEY) && !is_inadmissible(POLICY_NOT_DIRECT));
        assert_eq!(name(0x0214), "FEE_ALLOWANCE_SPENT");
        assert_eq!(name(0x2211), "WEAKENING_PENDING");
        assert!(!is_inadmissible(WEAKENING_PENDING));
        assert!(is_inadmissible(FEE_ALLOWANCE_SPENT));
        assert_eq!(name(0x0212), "SIGNER_THRESHOLD");
        assert_eq!(name(0x2905), "PAYOUT_KEY_NOT_OWN");
        assert_eq!(name(0x2906), "PENDING_TOO_SMALL");
        // The block's TDH day has its own code; P40's 0x0411 keeps its meaning.
        assert_eq!((name(0x0411), name(0x0412)), ("ETH_UPDATE_INVALID", "TDH_APPLY_INVALID"));
    }

    /// Rule version 5's block codes (8.10, 5.3): twelve in a row from 0x0418,
    /// after 2.8's 0x0417, none of them inadmissible (a block's verdict, as
    /// 0x0412 is), and a SystemItem kind unknown at the block's rule
    /// version keeps 0x0410.
    #[test]
    fn rule_version_5s_codes() {
        let v5 = [
            (TDH_ATTEST_ROUND, "TDH_ATTEST_ROUND"),
            (TDH_ATTEST_WINDOW, "TDH_ATTEST_WINDOW"),
            (TDH_ATTEST_DAY_NOT_STARTED, "TDH_ATTEST_DAY_NOT_STARTED"),
            (TDH_ATTEST_SIGNER, "TDH_ATTEST_SIGNER"),
            (TDH_ATTEST_SIGNATURE, "TDH_ATTEST_SIGNATURE"),
            (TDH_ATTEST_ROOT_HELD, "TDH_ATTEST_ROOT_HELD"),
            (TDH_ATTEST_NOTHING_NEW, "TDH_ATTEST_NOTHING_NEW"),
            (TDH_ATTEST_ITEMS, "TDH_ATTEST_ITEMS"),
            (TDH_ATTEST_KEYS, "TDH_ATTEST_KEYS"),
            (SYSTEM_ORDER, "SYSTEM_ORDER"),
            (TDH_APPLY_NOT_PASSED, "TDH_APPLY_NOT_PASSED"),
            (TDH_APPLY_WITH_AUTH, "TDH_APPLY_WITH_AUTH"),
        ];
        for (i, (code, want)) in v5.iter().enumerate() {
            assert_eq!(*code, 0x0418 + i as u16, "{want}");
            assert_eq!(name(*code), *want);
            assert!(!is_inadmissible(*code), "{want}");
        }
        assert_eq!(name(0x0424), "ETH_ATTEST_HEAD");
        assert_eq!(name(SYSTEM_TX_MISMATCH), "SYSTEM_TX_MISMATCH");
    }

    /// Rule version 13's codes (P61 "Ethereum input: rule version 13",
    /// "Reading Ethereum by proof: rule version 13"): seven block codes in
    /// a row from 0x0424, after rule version 5's 0x0423, none inadmissible
    /// (a block's verdict, as 0x0418 to 0x0423 are), and 0x2D40, a
    /// handler's failure. Rule version 18 names 0x042B and 0x2D41
    /// (`the_bridge_familys_codes`).
    #[test]
    fn rule_version_13s_codes() {
        let v13 = [
            (ETH_ATTEST_HEAD, "ETH_ATTEST_HEAD"),
            (ETH_ATTEST_ROUND, "ETH_ATTEST_ROUND"),
            (ETH_ATTEST_SIGNER, "ETH_ATTEST_SIGNER"),
            (ETH_ATTEST_SIGNATURE, "ETH_ATTEST_SIGNATURE"),
            (ETH_ATTEST_NOTHING_NEW, "ETH_ATTEST_NOTHING_NEW"),
            (ETH_ATTEST_ITEMS, "ETH_ATTEST_ITEMS"),
            (ETH_ATTEST_FULL, "ETH_ATTEST_FULL"),
        ];
        for (i, (code, want)) in v13.iter().enumerate() {
            assert_eq!(*code, 0x0424 + i as u16, "{want}");
            assert_eq!(name(*code), *want);
            assert!(!is_inadmissible(*code), "{want}");
        }
        assert_eq!(name(0x042F), "OVER_WINDOW", "the holds' codes follow the listed contracts'");
        assert_eq!((ETH_FORMAT_UNKNOWN, name(ETH_FORMAT_UNKNOWN)), (0x2D40, "ETH_FORMAT_UNKNOWN"));
        assert!(!is_inadmissible(ETH_FORMAT_UNKNOWN));
        // P40's codes the two operations fail with.
        assert_eq!(
            [NOT_FOUND, ALREADY_EXISTS, STALE_REFERENCE, INVALID_PROOF, INPUT_FROZEN],
            [0x1002, 0x1003, 0x1101, 0x1102, 0x1105]
        );
    }

    /// The codes of the listed contracts, the outbox and the bridge (P61
    /// 1.24, 1.25 and 1.26, rule version 18, proposed): four block codes
    /// after 0x042A, none inadmissible; the outbox's two, 0x2D41 and the
    /// bridge's six, handlers' failures. The new line checks add 0x3306.
    #[test]
    fn the_bridge_familys_codes() {
        let block = [
            (ETH_EVENTS_HEAD, "ETH_EVENTS_HEAD"),
            (ETH_EVENTS_FORM, "ETH_EVENTS_FORM"),
            (ETH_EVENTS_LINK, "ETH_EVENTS_LINK"),
            (ETH_EVENTS_ITEMS, "ETH_EVENTS_ITEMS"),
        ];
        for (i, (code, want)) in block.iter().enumerate() {
            assert_eq!(*code, 0x042B + i as u16, "{want}");
            assert_eq!(name(*code), *want);
            assert!(!is_inadmissible(*code), "{want}");
        }
        for (code, want) in [
            (0x2D01, "OUTBOX_FULL"),
            (0x2D08, "REGISTER_NOT_LIVE"),
            (0x2D41, "ETH_LINE_STATE"),
            (0x3301, "LINE_CLOSED"),
            (0x3302, "BRIDGE_CAP"),
            (0x3303, "BELOW_MINIMUM"),
            (0x3304, "WRONG_LINE_KIND"),
            (0x3305, "NOT_EXPIRED"),
            (0x3307, "CONTRACT_NOT_LIVE"),
        ] {
            assert_eq!(name(code), want);
            assert!(!is_inadmissible(code), "{want}");
        }
        assert_eq!(name(0x3306), "LINE_INVALID");
        assert!(!is_inadmissible(0x3306));
    }

    /// The decision export's and the delivery jobs' ten (P61 1.31,
    /// "Codes"): in a row from 0x2D0E, after the catalogue's 0x2D0D, with
    /// the section's names. Each is a handler's failure, charged, but a
    /// claim's: DELIVERY_FEE_CLAIM's checks are all admission's (step 9),
    /// so a claim that fails one, its job absent among them, is
    /// inadmissible and pays nothing.
    #[test]
    fn the_delivery_codes() {
        use crate::ops::code::{DECISION_EXPORT, DELIVERY_FEE_CLAIM, DELIVERY_JOB_FUND, DELIVERY_JOB_SETTLE};
        let want = [
            "EXPORT_NOT_SET",
            "RESULT_NOT_EXPORTABLE",
            "RESULT_EXPORTED",
            "JOB_EXISTS",
            "JOBS_FULL",
            "JOB_STATE",
            "NOT_RELAYER",
            "RELAYER_NOT_BOUND",
            "ENTRY_PENDING",
            "ENTRY_CLOSED",
        ];
        for (i, n) in want.iter().enumerate() {
            let code = 0x2D0E + i as u16;
            assert_eq!(name(code), *n, "0x{code:04X}");
            assert!(!is_inadmissible(code), "{n}");
        }
        assert_eq!((name(0x2D0D), name(0x2D18)), ("NO_END_DECIDED", "UNNAMED"));
        for code in [NOT_FOUND, JOB_STATE, NOT_RELAYER, RELAYER_NOT_BOUND] {
            assert!(is_inadmissible_for(DELIVERY_FEE_CLAIM, code), "0x{code:04X}");
            for op in [DECISION_EXPORT, DELIVERY_JOB_FUND, DELIVERY_JOB_SETTLE] {
                assert!(!is_inadmissible_for(op, code), "0x{op:04X} 0x{code:04X}");
            }
        }
        assert!(!is_inadmissible_for(DELIVERY_FEE_CLAIM, ENTRY_PENDING));
    }

    /// The pTDH row's codes (P65 section 10's table): twenty in a row from
    /// 0x2801, P65's names, only 0x2811 inadmissible (step 9's, free), and
    /// 0x2815 on reserved.
    #[test]
    fn the_ptdh_rows_codes() {
        let want = [
            "PTDH_CAP",
            "PTDH_GRANT_ABSENT",
            "PTDH_NOT_GRANTEE",
            "PTDH_OUT_OF_SCOPE",
            "PTDH_LAPSED",
            "PTDH_GRANT_USED",
            "PTDH_NOT_LIVE",
            "PTDH_NOT_PARTY",
            "PTDH_SCOPE_TARGET",
            "PTDH_SCOPE_OVERLAP",
            "PTDH_TOO_MANY",
            "PTDH_END_DAY",
            "PTDH_SELF_GRANT",
            "PTDH_GRANTEE_KIND",
            "PTDH_REDUCTION_UNDER_WAY",
            "PTDH_RATING_NOT_OURS",
            "PTDH_VOTES_NOT_OPEN",
            "PTDH_CAP_REP",
            "PTDH_CAP_NIC",
            "PTDH_CAP_WAVE_REP",
        ];
        for (i, n) in want.iter().enumerate() {
            let code = 0x2801 + i as u16;
            assert_eq!(name(code), *n, "0x{code:04X}");
            assert_eq!(is_inadmissible(code), code == PTDH_VOTES_NOT_OPEN, "{n}");
        }
        assert_eq!((PTDH_CAP, PTDH_VOTES_NOT_OPEN, PTDH_CAP_WAVE_REP), (0x2801, 0x2811, 0x2814));
        assert_eq!(name(0x2815), "UNNAMED");
    }

    /// Private groups' codes, 0x2510 to 0x2521: the four only the
    /// key-epoch envelope gives are inadmissible by their code; the rest a
    /// handler gives too, so they depend on the key type, and are
    /// inadmissible for KEY_EPOCH_PROPOSAL, which only the epoch key signs.
    /// 0x2522 on stay reserved.
    #[test]
    fn rule_version_17s_codes() {
        let want = [
            (0x2510, "PRIVATE_GROUP_ABSENT"),
            (0x2511, "PRIVATE_GROUP_RESTARTED"),
            (0x2512, "WAVE_HAS_GROUP"),
            (0x2513, "EPOCH_MISMATCH"),
            (0x2514, "REF_SLOT_STALE"),
            (0x2515, "COMMIT_WINDOW_FULL"),
            (0x2516, "PROPOSAL_INDEX"),
            (0x2517, "REPAIR_TARGET"),
            (0x2518, "REPAIR_NOT_ALLOWED"),
            (0x2519, "GROUP_RATE"),
            (0x251A, "KEY_SOURCE"),
            (0x251B, "GROUP_DAY_CAP"),
            (0x251C, "GROUP_PAYER_INACTIVE"),
            (0x251D, "GROUP_CAP_ASSET"),
            (0x251E, "GROUP_NOT_PUBLIC"),
            (0x251F, "JOINER_NOT_READER"),
            (0x2520, "REWIND_TOO_DEEP"),
            (0x2521, "GROUP_PAY_ENDED"),
        ];
        use crate::ops::code::{KEY_EPOCH_COMMIT, KEY_EPOCH_PROPOSAL, PRIVATE_GROUP_CREATE};
        for (code, n) in want {
            assert_eq!(name(code), n, "0x{code:04X}");
            let envelope_only = matches!(code, 0x251B | 0x251C | 0x251D | 0x2521);
            assert_eq!(is_inadmissible(code), envelope_only, "{n}");
            assert!(is_inadmissible_for(KEY_EPOCH_PROPOSAL, code), "{n}");
            assert_eq!(is_inadmissible_for(KEY_EPOCH_COMMIT, code), envelope_only, "{n}");
            assert_eq!(is_inadmissible_for(PRIVATE_GROUP_CREATE, code), envelope_only, "{n}");
            // The commit's two forms: the epoch key's, every code
            // admission's; a joiner's, its handler's refusals charged.
            assert!(is_inadmissible_signed(KEY_EPOCH_COMMIT, 4, code), "{n}");
            assert_eq!(is_inadmissible_signed(KEY_EPOCH_COMMIT, 1, code), envelope_only, "{n}");
            assert_eq!(is_inadmissible_signed(KEY_EPOCH_COMMIT, 6, code), envelope_only, "{n}");
        }
        assert!(!is_inadmissible_for(KEY_EPOCH_PROPOSAL, OK));
        assert!(!is_inadmissible_signed(KEY_EPOCH_COMMIT, 4, OK));
        assert_eq!((PRIVATE_GROUP_ABSENT, REWIND_TOO_DEEP, GROUP_PAY_ENDED), (0x2510, 0x2520, 0x2521));
        assert_eq!(name(0x2522), "UNNAMED");
    }

    /// Delayed large payments' codes (P61, rule version 17): five in a row
    /// from 0x042F, each step 9's and so inadmissible, the block's verdict
    /// codes before them left as they were.
    #[test]
    fn delayed_large_payments_codes() {
        let want = ["OVER_WINDOW", "HOLD_FULL", "HOLD_EXISTS", "NOT_A_PAYMENT", "NO_SUCH_HOLD"];
        for (i, n) in want.iter().enumerate() {
            let code = 0x042F + i as u16;
            assert_eq!(name(code), *n, "0x{code:04X}");
            assert!(is_inadmissible(code), "{n}");
        }
        assert_eq!((OVER_WINDOW, NO_SUCH_HOLD), (0x042F, 0x0433));
        assert!(!is_inadmissible(TDH_APPLY_WITH_AUTH));
        assert_eq!(name(0x0434), "UNNAMED");
    }

    /// A contract wallet's delegate (P61, rule version 19, proposed): the
    /// renounce's and the end's codes, a key wallet's rule that no list with
    /// a key meets, and the AUTH item's top. Each a handler's or a check's
    /// failure, none inadmissible.
    #[test]
    fn the_delegates_codes() {
        let want = [
            (NOT_DELEGATE, 0x211A, "NOT_DELEGATE"),
            (NO_DELEGATE, 0x211B, "NO_DELEGATE"),
            (RULE_NEEDS_KEY, 0x2218, "RULE_NEEDS_KEY"),
            (AUTH_VERSION_FAR, 0x2C2A, "AUTH_VERSION_FAR"),
        ];
        for (code, n, s) in want {
            assert_eq!((code, name(n)), (n, s));
            assert!(!is_inadmissible(code), "{s}");
        }
    }

    /// Messaging devices' codes (P61 "Messaging devices and records",
    /// rule version 18, its "Errors" table, the draft rules):
    /// three from 0x2230, each MLS_DEVICE_SET's
    /// handler's and so charged, never inadmissible; 0x2233 on stay
    /// reserved, and the records' provisional 0x3A01 and 0x3A02 stay
    /// unnamed until a rule version opens them.
    #[test]
    fn messaging_devices_codes() {
        let want = ["DEVICE_OUTLIVES_KEY", "DEVICE_LIFETIME", "DEVICE_WALLET_FIELD"];
        for (i, n) in want.iter().enumerate() {
            let code = 0x2230 + i as u16;
            assert_eq!(name(code), *n, "0x{code:04X}");
            assert!(!is_inadmissible(code), "{n}");
        }
        assert_eq!((DEVICE_OUTLIVES_KEY, DEVICE_WALLET_FIELD), (0x2230, 0x2232));
        assert_eq!((name(0x2233), name(0x3A01), name(0x3A02)), ("UNNAMED", "UNNAMED", "UNNAMED"));
    }

    /// P61 1.17, appendix B originally named three AI handler failures.
    /// Part D adds the proof kind check.
    #[test]
    fn the_ai_rows_codes() {
        for (code, n) in [(SERVING_KEY, "SERVING_KEY"), (BAD_PATH_OR_SIG, "BAD_PATH_OR_SIG"), (STATUS, "STATUS")] {
            assert_eq!(name(code), n);
            assert!(!is_inadmissible(code), "{n}");
        }
        assert_eq!((SERVING_KEY, BAD_PATH_OR_SIG, STATUS), (0x3008, 0x3043, 0x305C));
        assert_eq!(name(0x3005), "PROOF_KIND");
        for c in [0x3001, 0x3007, 0x3042, 0x305B, 0x305D] {
            assert_eq!(name(c), "UNNAMED", "0x{c:04X}");
        }
    }

    /// Rule version 12's created assets (catalogue F.7): four handler
    /// codes, none inadmissible. 0x3403 and 0x290A, the catalogue's
    /// refusals of an unbound address, are not used: a created asset sits
    /// at any address.
    #[test]
    fn the_created_assets_codes() {
        let want = [
            (TEST_ASSET_TRANSFER, 0x290D, "TEST_ASSET_TRANSFER"),
            (ASSET_KIND, 0x3401, "ASSET_KIND"),
            (SUPPLY_CAP, 0x3402, "SUPPLY_CAP"),
            (TEST_ASSET, 0x340E, "TEST_ASSET"),
        ];
        for (code, n, s) in want {
            assert_eq!((code, name(code)), (n, s));
            assert!(!is_inadmissible(code), "{s}");
        }
        assert_eq!((name(0x290A), name(0x3403)), ("UNNAMED", "ASSET_RECIPIENT_NOT_BOUND"));
    }

    /// Rule version 12's 6529 NFT (catalogue NF1.9): eighteen handler codes,
    /// none inadmissible, the held sends' two and WORK_CREATE's
    /// SPLIT_UNSIGNED among them. The catalogue also names later paths.
    #[test]
    fn the_nft_codes() {
        let want = [
            (COLLECTION_LOCKED, 0x3404, "COLLECTION_LOCKED"),
            (INSUFFICIENT_HOLDING, 0x3405, "INSUFFICIENT_HOLDING"),
            (NFT_SELF_TRANSFER, 0x3408, "NFT_SELF_TRANSFER"),
            (WORK_NOT_OPEN, 0x3410, "WORK_NOT_OPEN"),
            (WORK_RETIRED, 0x3411, "WORK_RETIRED"),
            (POWER_NOT_HELD, 0x3412, "POWER_NOT_HELD"),
            (COVENANT_BANNED, 0x3413, "COVENANT_BANNED"),
            (CLASS_CLOSED, 0x3414, "CLASS_CLOSED"),
            (PRICE_MISMATCH, 0x3417, "PRICE_MISMATCH"),
            (UNIT_STATE, 0x341A, "UNIT_STATE"),
            (RECEIPT_LIMIT, 0x341B, "RECEIPT_LIMIT"),
            (ORIGINAL_USED, 0x341C, "ORIGINAL_USED"),
            (CLASS_RULE, 0x341D, "CLASS_RULE"),
            (MINT_NOT_AUTHORIZED, 0x341E, "MINT_NOT_AUTHORIZED"),
            (FLOOR_UNMET, 0x3422, "FLOOR_UNMET"),
            (RECEIPT_EXPIRED, 0x3423, "RECEIPT_EXPIRED"),
            (DRAFT_EXPIRED, 0x3424, "DRAFT_EXPIRED"),
            (OFFER_NOT_READY, 0x3421, "OFFER_NOT_READY"),
            (SPLIT_UNSIGNED, 0x3425, "SPLIT_UNSIGNED"),
        ];
        for (code, n, s) in want {
            assert_eq!((code, name(code)), (n, s));
            assert!(!is_inadmissible(code), "{s}");
        }
        for (code, expected) in [
            (0x3403, "ASSET_RECIPIENT_NOT_BOUND"),
            (0x3415, "MINT_WINDOW"),
            (0x3416, "MINT_BY_SALE"),
            (0x3418, "UNIT_BOUND"),
            (0x3419, "GIFT_NOT_ALLOWED"),
        ] {
            assert_eq!(name(code), expected, "0x{code:04X}");
        }
    }

    /// Rule version 14's market (catalogue NF2.9, and FILL_HELD for the
    /// clearing step's held fill): seven handler codes, none inadmissible.
    /// The catalogue adds gift, auction and sale checks to this range.
    #[test]
    fn the_market_codes() {
        let want = [
            (SALE_OPEN, 0x343D, "SALE_OPEN"),
            (SELF_FILL, 0x3407, "SELF_FILL"),
            (ORDER_CURRENCY, 0x3409, "ORDER_CURRENCY"),
            (ORDER_QUANTITY, 0x340A, "ORDER_QUANTITY"),
            (ORDER_NOT_STARTED, 0x3432, "ORDER_NOT_STARTED"),
            (ORDER_PRIVATE, 0x3433, "ORDER_PRIVATE"),
            (FILL_LIMIT, 0x3435, "FILL_LIMIT"),
            (FILL_HELD, 0x3449, "FILL_HELD"),
        ];
        for (code, n, s) in want {
            assert_eq!((code, name(code)), (n, s));
            assert!(!is_inadmissible(code), "{s}");
        }
        assert_eq!(name(0x3430), "ORDER_DEAD");
        assert_eq!(name(0x3436), "BATCH_EMPTY");
        for (code, expected) in [
            (0x3431, "UNNAMED"),
            (0x3434, "SALE_UNDER_GIFT"),
            (0x3437, "AUCTION_TIME"),
            (0x3438, "BID_TOO_LOW"),
            (0x3439, "SALE_HORIZON"),
            (0x343B, "UNNAMED"),
            (0x343E, "MAKER_KEEP"),
        ] {
            assert_eq!(name(code), expected, "0x{code:04X}");
        }
    }

    /// Rule version 18's content changes (the catalogue's NF1 and NF3.10):
    /// five handler codes, none inadmissible. Later seed checks use
    /// the two numbers before SEED_PENDING.
    #[test]
    fn the_content_codes() {
        let want = [
            (ACT_NOT_PENDING, 0x341F, "ACT_NOT_PENDING"),
            (CANCEL_SAME_WALLET, 0x3420, "CANCEL_SAME_WALLET"),
            (MODE_RULE, 0x3450, "MODE_RULE"),
            (OFFER_EARLY, 0x3451, "OFFER_EARLY"),
            (VERSION_RANGE, 0x3452, "VERSION_RANGE"),
            (SEED_PENDING, 0x345D, "SEED_PENDING"),
            (RIGHT_NOT_GRANTABLE, 0x3470, "RIGHT_NOT_GRANTABLE"),
            (RIGHT_TAKEN, 0x3471, "RIGHT_TAKEN"),
            (NFT_GRANT_LIMIT, 0x3472, "NFT_GRANT_LIMIT"),
            (GRANT_FIXED, 0x3473, "GRANT_FIXED"),
            (VOTE_ASSIGNED, 0x3476, "VOTE_ASSIGNED"),
            (TERM_RANGE, 0x3478, "TERM_RANGE"),
            (BOUND_NO_HOLD, 0x348D, "BOUND_NO_HOLD"),
            (SET_APPROVAL, 0x34B8, "SET_APPROVAL"),
            (SET_SHAPE, 0x34B9, "SET_SHAPE"),
            (NO_TWIN, 0x34BA, "NO_TWIN"),
            (SEAL_STATE, 0x34BB, "SEAL_STATE"),
            (CUSTODY_TERM, 0x34BC, "CUSTODY_TERM"),
            (SEAL_NOT_DUE, 0x34BE, "SEAL_NOT_DUE"),
            (SEAL_MISMATCH, 0x34BF, "SEAL_MISMATCH"),
        ];
        for (code, n, s) in want {
            assert_eq!((code, name(code)), (n, s));
            assert!(!is_inadmissible(code), "{s}");
        }
        assert_eq!(name(OFFER_NOT_READY), "OFFER_NOT_READY");
        assert_eq!(name(0x3453), "MACHINE_RULE");
        assert_eq!(name(0x3454), "STATE_MISMATCH");
        assert_eq!(name(0x3455), "TRIGGER_UNMET");
        assert_eq!(name(0x3456), "DRAFT_ORDER");
        assert_eq!(name(0x3458), "BLOB_RETIRED");
        assert_eq!(name(0x3459), "BLOB_INCOMPLETE");
        assert_eq!(name(0x345A), "SCRIPT_RULE");
        assert_eq!(name(0x3461), "ENDOW_DRAWER");
        assert_eq!(name(0x3462), "ENDOW_BOUND");
        assert_eq!(name(0x3463), "ATTEST_DUPLICATE");
        assert_eq!(name(0x3464), "ATTEST_LIST_FULL");
        assert_eq!(name(0x3465), "ATTEST_SLOT");
        assert_eq!(name(0x3466), "ATTEST_OUTRANKED");
        assert_eq!(name(0x3467), "ATTEST_FIXED");
        assert_eq!(name(0x3468), "ATTEST_LANE");
        assert_eq!(name(0x3469), "CLAIM_NOT_ALLOWED");
        assert_eq!(name(0x346A), "ATTEST_DEAD");
        for (code, expected) in [(0x345B, "SEED_TERMS"), (0x345C, "SEED_NOT_READY")] {
            assert_eq!(name(code), expected, "0x{code:04X}");
        }
    }

    /// Rule version 19's pools (P61 "Pools"): six handler codes, none
    /// inadmissible.
    #[test]
    fn the_pools_codes() {
        let want = [
            (ASSET_NOT_POOLABLE, 0x3501, "ASSET_NOT_POOLABLE"),
            (SLIPPAGE, 0x3502, "SLIPPAGE"),
            (LIQUIDITY_TOO_LOW, 0x3503, "LIQUIDITY_TOO_LOW"),
            (ASSET_NOT_IN_POOL, 0x3504, "ASSET_NOT_IN_POOL"),
            (TEST_POOL, 0x3505, "TEST_POOL"),
            (SWAP_HELD, 0x3506, "SWAP_HELD"),
        ];
        for (code, n, s) in want {
            assert_eq!((code, name(code)), (n, s));
            assert!(!is_inadmissible(code), "{s}");
        }
        assert_eq!(name(0x3507), "UNNAMED");
    }
}
