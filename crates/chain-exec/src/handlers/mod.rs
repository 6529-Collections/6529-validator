//! Operation handlers (step 10): P40 §6's, with CHAIN-SPEC §5.5's changes.
//!
//! A handler runs after step 9 and the envelope's writes, in an overlay of
//! its own (`tx::execute_with`). It returns `Fail::Rule` with P40's code
//! for a failed check: the overlay is dropped, so none of its writes stay,
//! and the nonce stays used. `Fail::Stop` stops the block. It adds its
//! work beyond the base opWork to `cx.meter` as it goes, at the points
//! CHAIN-SPEC 5.4 names, and a meter past `maxWork` stops it with 0x1009.
//! Checks run in P40's order.
//!
//! **Result details.** The detail is in `resultsRoot` (CHAIN-SPEC 2.4), so
//! it is consensus. CHAIN-SPEC 5.5 ("Details") pins it for 5.5's handlers,
//! after P40 §2.6: a body field's number (`field << 16`) and a list item's
//! 1-based position, the field the failing check names in P40's table,
//! or 0 when it names none; 0x1008 names the field whose value
//! overflowed, or 0 when the overflow is in a derived value; 0x1005 is 0.
//! 1.9 to 1.12 pin the policy, pending, payout and proposal handlers'.
//! Every detail, in one table; each row is asserted in its handler's
//! tests. In rule version 1 a grant lists no scopes (step 6 refuses them,
//! 0x010D, field 7: `Rules::grant_scopes`), so 0x1005 never occurs there
//! (draft A); its rows hold for a rule version that allows scopes.
//!
//! | Operation | Check | Code | Detail field |
//! | --- | --- | --- | --- |
//! | PROFILE_REPLACE | the grant's scopes (`check_scope`) | 0x1005 | 0 |
//! | PROFILE_REPLACE | 1: the stored version | 0x1001 | 1 `expectedVersion` |
//! | PROFILE_REPLACE | 2: the same document | 0x100C | 2 `docCid` |
//! | PROFILE_REPLACE | the version past 2^32 - 1 | 0x1008 | 1 `expectedVersion` |
//! | HANDLE_CLAIM | 1: the current handle | 0x1001 | 2 `expectedCurrent` |
//! | HANDLE_CLAIM | 2: CLAIMED, or RESERVED until after tau | 0x2103, 0x2104 | 1 `handle` |
//! | HANDLE_CLAIM | the cooldown's end past 2^64 - 1 | 0x1008 | 0 |
//! | NONCE_SKIP | 1: the key can't sign for p | 0x2202 | 1 `keyId` |
//! | NONCE_SKIP | 2: the range | 0x2201 | 3 `newNext` |
//! | CAPABILITY_GRANT | 1: already ended | 0x100E | 10 `expiresAt` |
//! | CAPABILITY_GRANT | 4: the key is ACTIVE | 0x2204 | 2 `grantee` |
//! | CAPABILITY_GRANT | keyType 1 at an address bound to p | 0x2101 | 2 `grantee` |
//! | CAPABILITY_GRANT | 5: maxSessionKeys | 0x2301 | 0 |
//! | CAPABILITY_GRANT | 6: maxGrants | 0x2302 | 0 |
//! | CAPABILITY_GRANT | rule version 18, a champion's keyType 2: not released (`champions::term_key`) | 0x3157 | header field 2 `principal` |
//! | CAPABILITY_GRANT | rule version 18, a champion's keyType 2: the start's term closed, or its key stored | 0x3158 | 9 `notBefore` |
//! | CAPABILITY_REVOKE | 1: no such grant | 0x1002 | 1 `grantId` |
//! | CAPABILITY_REVOKE | 2: not p's, nor the signing key's | 0x1004 | 1 `grantId` |
//! | CAPABILITY_REVOKE | 3: the stored version | 0x1001 | 2 `expectedVersion` |
//! | CAPABILITY_REVOKE | 4: not OFFERED or ACTIVE | 0x2304 | 1 `grantId` |
//! | CAPABILITY_REVOKE | the version past 2^32 - 1 | 0x1008 | 2 `expectedVersion` |
//! | IDENTITY_CREATE | no TDH day applied | 0x210A | 0 |
//! | IDENTITY_CREATE | 1: the signing wallet is bound | 0x2101 | 0 |
//! | IDENTITY_CREATE | 2: a wallet of its cluster is bound | 0x2102 | 0 |
//! | IDENTITY_CREATE | 3-5: the legacy profile, its wallets, its end | 0x2105-0x2107 | 1 `legacyId` (CHAIN-SPEC 5.5) |
//! | IDENTITY_CREATE | 6: CLAIMED, or RESERVED until after tau | 0x2103, 0x2104 | 2 `handle` |
//! | RATING_SET | a reduction of the rater and matter under way, or a merge naming the rater | 0x2705 | 0 (CHAIN-SPEC §5.5, 5.7) |
//! | RATING_SET | a MERGING or MERGED target, the value's size not lowered | 0x210C | 0 (CHAIN-SPEC 5.7) |
//! | RATING_SET | 1: the target is no identity (a SHARED account, or no Principal record), or not ACTIVE or HELD | 0x100F | 3 `target` |
//! | RATING_SET | the grant's scopes, after the target check | 0x1005 | 0 |
//! | RATING_SET | 2: the target resolves to p | 0x2701 | 3 `target` |
//! | RATING_SET | 3: the rating's version | 0x1001 | 7 `priorVersion` (P40) |
//! | RATING_SET | 4: no such category | 0x2703 | 4 `category` |
//! | RATING_SET | 5: over the cap | 0x2702 | 6 `value` |
//! | RATING_SET | 6: maxRatingsPerRater | 0x2704 | 0 |
//! | RATING_SET | 7: the grant's budget of the matter | 0x100D | 0 |
//! | BALANCE_TRANSFER | 2: a PRINCIPAL recipient is not ACTIVE or HELD | 0x100F | 4 `recipient` |
//! | BALANCE_TRANSFER | 3: the resolved recipient is p | 0x2901 | 4 `recipient` |
//! | BALANCE_TRANSFER | 5: `Balance[p]` below the amount | 0x1007 | 2 `amount` |
//! | BALANCE_TRANSFER | a credit that would pend, below `minPendingAmount` | 0x2906 | 0 (CHAIN-SPEC §5.5) |
//! | BALANCE_TRANSFER | a credit that would pend, at a pending bound | 0x2902 | 0 (CHAIN-SPEC §5.5) |
//! | PAYOUT_SET | the key is not the account's | 0x2905 | 1 `validatorKeyId` (CHAIN-SPEC §5.5) |
//! | PAYOUT_SET | an ACCOUNT recipient is the account, or its default route names the account | 0x2904 | 2 `recipients`, the item (CHAIN-SPEC §5.5) |
//! | PAYOUT_SET | an ACCOUNT recipient is not ACTIVE or HELD | 0x100F | 2 `recipients`, the item (CHAIN-SPEC §5.5) |
//! | SHARED_CREATE, POLICY_SET, RECOVERY_START | each member: not bound (an identity's), then, when new, not proven | 0x220E, 0x2206 | 2 `members`, the member (CHAIN-SPEC 1.9) |
//! | POLICY_SET, RECOVERY_START | an identity's time or weight node | 0x2210 | 3 `nodes`, the node (CHAIN-SPEC 1.9) |
//! | POLICY_SET | a weakening change while a RECOVERY waits | 0x220F | 0 (CHAIN-SPEC 1.9) |
//! | RECOVERY_START | a WEAKENING waits, not yet due | 0x2211 | 0 (CHAIN-SPEC 1.9, draft A) |
//! | POLICY_CANCEL | 1, 2: nothing of that kind waits | 0x1002 | 1 `kind` (CHAIN-SPEC 1.9) |
//! | POLICY_CANCEL | 3: not the account's proposal; not OPEN | 0x1002, 0x2208 | 2 `proposalId` (CHAIN-SPEC 1.12) |
//! | PROPOSAL_CREATE | 1, 2: no policy; MONEY not a proposal-mode rule | 0x1002, 0x220A | 1 `account` (CHAIN-SPEC 1.12) |
//! | PROPOSAL_CREATE | 3: expiry not after tau, or past maxProposalMs | 0x100E, 0x1006 | 2 `expiresAt` (CHAIN-SPEC 1.12) |
//! | PROPOSAL_CREATE | 4-6: no TDH day; not eligible; no room | 0x210A, 0x220B, 0x2207 | 0 (CHAIN-SPEC 1.12) |
//! | PROPOSAL_APPROVE, PROPOSAL_EXECUTE | no such proposal; closed | 0x1002, 0x2208 | 1 `proposalId` (CHAIN-SPEC 1.12) |
//! | PROPOSAL_APPROVE | an approval that recovers no wallet | 0x220C | 2 `approvals`, the entry (CHAIN-SPEC 1.12) |
//! | PROPOSAL_EXECUTE | a read of no REP node or approver | 0x1002 | 2 `repReads`, the read (CHAIN-SPEC 1.12) |
//! | PROPOSAL_EXECUTE | REP not settled; rule not met; the action's codes | 0x2209, 0x220D, BALANCE_TRANSFER's | 0 (CHAIN-SPEC 1.12) |
//! | DELEGATION_REVOKE | 1: a wallet's record, and the wallet not bound to p | 0x2121 | 2 `holder` (P61 1.14) |
//! | DELEGATION_REVOKE | 2: no such record | 0x2120 | 0 (P61 1.14) |
//! | HANDLE_RELEASE | 1: the current handle | 0x1001 | 1 `expectedCurrent` (rule version 10) |
//! | HANDLE_RELEASE | the cooldown's end past 2^64 - 1 | 0x1008 | 0 (rule version 10) |
//! | IDENTITY_EXIT | 1: the signing wallet not bound to `from` | 0x2111 | 1 `from` (rule version 10) |
//! | IDENTITY_EXIT | 2: the identity's last wallet | 0x2110 | 0 (rule version 10) |
//! | DELEGATION_MANAGER_SET, DELEGATION_MANAGER_REVOKE | 1: no live manager record, or an identity holder not an ACTIVE PERSON | 0x2122 | 2 `holder` (rule version 10) |
//! | DELEGATION_MANAGER_REVOKE, DELEGATION_RENOUNCE | no such record | 0x2120 | 0 (rule version 10) |
//! | PROFILE_STATEMENT_SET | 4.1: a session key over a wallet-only slot | 0x1004 | 1 `slot` (D192) |
//! | PROFILE_STATEMENT_SET | 4: the slot's version | 0x1001 | 2 `expectedVersion` (D192) |
//! | PROFILE_STATEMENT_SET | 4: the same type and commitment | 0x100C | 4 `contentHash` (D192) |
//! | PROFILE_STATEMENT_REMOVE | 4: an empty slot | 0x1002 | 1 `slot` (D192) |
//! | PROFILE_STATEMENT_REMOVE | 4.1: a session key over a wallet-only slot | 0x1004 | 1 `slot` (D192) |
//! | PROFILE_STATEMENT_REMOVE | 4: the stored version | 0x1001 | 2 `expectedVersion` (D192) |
//! | IDENTITY_MERGE | 1: a merge into p; into `from` | 0x2114 | 0; 1 `from` (P61, rule version 10) |
//! | IDENTITY_MERGE | 2: a reduction of p or q under way | 0x2705 | 0 (P61) |
//! | IDENTITY_MERGE | 3: p's and q's wallets past maxWalletsPerIdentity | 0x210F | 0 (P61) |
//! | IDENTITY_MERGE | 4: the aliases past maxMergedAliases | 0x1006 | 1 `from` (P61) |
//! | IDENTITY_MERGE | 5: p, then q, above its cap | 0x2113 | 0 (p); 1 `from` (q) (P61) |
//! | IDENTITY_MERGE | 6: `keepHandle` 1 and q has no handle | 0x1002 | 2 `keepHandle` (P61) |
//! | IDENTITY_MERGE | 7: entry 0's address short of the reserve | 0x1007 | 0 (P61) |
//! | IDENTITY_MERGE | 8: with P65's row, p's lent TDH in use (`usedRep`, `usedNic` or `usedWaveRep` above 0) | 0x2118 | 0 (P61) |
//! | IDENTITY_MERGE_STEP | no merge into `into` | 0x1002 | 1 `into` (P61) |
//! | PROVIDER_REGISTER | a record for the signer (`ai`) | 0x1003 | 0 (P61 1.17) |
//! | PROVIDER_UPDATE | no record; a stale version; `pause` against the status; no change; version 2^32 - 1 (`ai`) | 0x1002, 0x1001, 0x305C, 0x100C, 0x1008 | 0; 1; 6; 0; 1 (P61 1.17) |
//! | SERVING_GRANT | lapsed; posted over 7 days ahead; the anchor's epoch not ended, more than 7 days before, not held, another mix; no record; not the next version; a signature not the account's; another provider's key; proofs not the new keys'; a proof that fails; no key index left (`ai`) | 0x100E, 0x1006, 0x1002, 0x1006, 0x1002, 0x1001, 0x1002, 0x1001, 0x3043, 0x3008, 0x3008, 0x3008, 0x1006 | 6; 6; 7; 7; 7; 8; 1; 2; 9; 3, the item; 4; 4, the item; 3 (P61 1.17) |
//! | MODEL_REGISTER | a REGISTERED entry under the body's ID; no base entry; a WITHDRAWN base (`ai_models`) | 0x1003, 0x1002, 0x100F | 0; 14; 14 (6529 AI's part A) |
//! | MODEL_WITHDRAW | no entry; not its registrant; not REGISTERED (`ai_models`) | 0x1002, 0x1004, 0x100F | 1; 1; 1 (6529 AI's part A) |
//! | CHANNEL_OPEN | an end date outside the lifetimes; no Provider; not ACTIVE; no INFERENCE; no serving key; the provider's own voucher key; the balance short of `amount` (`ai_channels`) | 0x3016, 0x1002, 0x100F, 0x3028, 0x3008, 0x3029, 0x1007 | 3; 1; 1; 1; 1; 5; 2 (rule version 15) |
//! | CHANNEL_CLAIM | no channel; not its provider; at or past `settleAt`; `issuedAt` after the block; over `deposited`; a voucher that doesn't verify; at or below `paid` (`ai_channels`) | 0x1002, 0x1004, 0x3021, 0x3027, 0x3023, 0x3022, 0x100C | 1; 1; 1; 6; 2; 7; 0 (rule version 15) |
//! | CHANNEL_CLOSE_COOP | no channel; neither side; at or past `settleAt`; at or past `validUntil`; `finalPaid` outside `paid` to `deposited`; the buyer's side; the provider's side (`ai_channels`) | 0x1002, 0x1004, 0x3021, 0x100E, 0x3023, 0x3022, 0x3022 | 1; 1; 1; 5; 2; 3; 4 (rule version 15) |
//! | CHAMPION_CREATE | not an ACTIVE identity; a champion already; not one wallet, or one never signed; a consent that doesn't recover to it (`champions`) | 0x100F, 0x1003, 0x3153, 0x3143 | 1; 1; 1; 4 (rule version 17) |
//! | CHAMPION_UPDATE | no Champion; not its founder (`champions`) | 0x100F, 0x3151 | 1; 1 (rule version 17) |
//! | STORE_ROOT_SET | not a champion; a first root not version 1; flags not the store's; not the last version plus 1; within an hour of the last (`champions`) | 0x100F, 0x314B, 0x314C, 0x314B, 0x314A | header field 2; 3; 2; 3; 1 (rule version 17) |
//! | CHAMPION_RELEASE | no Champion; not its founder; released already (`champions`) | 0x100F, 0x3151, 0x3156 | 1; 1; 1 (rule version 18) |
//! | CHAMPION_LIST | no Champion; not released; a term closed or keyed; not the block's day or no Roster record; an index past `keys`, or an entry not active or not the signer's; sent already in the window and day (`champions`) | 0x100F, 0x3157, 0x3158, 0x3159, 0x3159, 0x315A | 1; 1; 2; 9; 10; 10 (rule version 18) |
//! | CURATION_CREATE | no Wave; not OPEN; not a manager; a stale version; `curators` not resolving (`curation`) | 0x1002, 0x2501, 0x1004, 0x1001, 0x2401 | 1; 1; 1; 2; 3 (P61 "Curation", proposed) |
//! | CURATION_REPLACE | no Curation; CLOSED; its wave CLOSED; not a manager; a stale version; `curators` not resolving; no change; `version` at 2^32 - 1 (`curation`) | 0x1002, 0x2508, 0x2501, 0x1004, 0x1001, 0x2401, 0x100C, 0x1008 | 1; 1; 1; 1; 2; 3; 0; 2 (P61 "Curation", proposed) |
//! | CURATION_CLOSE | CURATION_REPLACE's first five; `version` at 2^32 - 1 (`curation`) | as there; 0x1008 | as there; 2 (P61 "Curation", proposed) |
//! | CURATION_ENTRY_SET | no Curation; CLOSED; its wave CLOSED; not a curator; a stale curation version; a removal of an item not held; a stale item version; an add of no Entry, of another wave's, of one neither ACTIVE nor WINNER; a move to the same `orderKey`; an add at 2^32 - 1 items; a move at item version 2^32 - 1 (`curation`) | 0x1002, 0x2508, 0x2501, 0x1004, 0x1001, 0x1002, 0x1001, 0x1002, 0x2504, 0x2609, 0x100C, 0x1008, 0x1008 | 1; 1; 1; 1; 2; 3; 5; 3; 3; 3; 0; 0; 5 (P61 "Curation", proposed) |
//! | BATCH_TRANSFER | 1: the sender's balance short of the sum; 2: an output's credit over a held transfers bound (`batch`) | 0x1007, 0x2902 | 2; 2, the output (rule version 18) |
//! | MLS_DEVICE_SET | 1: the key not ACTIVE, or its grant not live (`devices`) | 0x2202 | 1 `keyId` (rule version 18) |
//! | MLS_DEVICE_SET | 2: `expiresAt` passed, after the grant's, past 90 days | 0x100E, 0x2230, 0x2231 | 6 `expiresAt` (rule version 18) |
//! | MLS_DEVICE_SET | 3: the stored version | 0x1001 | 7 `expectedVersion` (rule version 18) |
//! | MLS_DEVICE_SET | 4: a session key's change of `mlsSigKey`, of `suites` | 0x2232 | 2, 3 (rule version 18) |
//! | MLS_DEVICE_SET | the version past 2^32 - 1 | 0x1008 | 7 `expectedVersion` (rule version 18) |
//! | MLS_DEVICE_REMOVE | 1: no record; 2: the stored version (`devices`) | 0x1002, 0x1001 | 1 `keyId`; 2 `expectedVersion` (rule version 18) |
//! | PRIVATE_GROUP_CREATE | the wave; its group; the controller; no champion; `payUntilMs` | 0x1002, 0x2501, 0x2512, 0x1004 field 1; 0x3153 0; 0x0109 field 8 (P61 "Private groups", `private_groups`) |
//! | KEY_EPOCH_COMMIT, joiner | the group; RULE and PUBLIC; the wave; no repairer; the epoch; `refSlot`; the window; a reader; the hour | 0x2510, 0x2511, 0x251E, 0x2501, 0x251A field 1; 0x2513 field 2; 0x2514 field 3; 0x2515 0; 0x251F field 1; 0x2519 0 |
//! | KEY_EPOCH_REPAIR | the group, the wave; the repair rule; the depth; the hour; the target; the key source | 0x2510, 0x2511, 0x2501, 0x2518 field 1; 0x2520 field 2; 0x2519 0; 0x2517, 0x251A field 2 |
//! | PRIVATE_GROUP_RESTART | the group, the wave; a manager; the versions; the rate; no champion; `payUntilMs` | 0x2510, 0x2511, 0x2501, 0x1004 field 1; 0x1001 field 2, 3; 0x2519 0; 0x3153 0; 0x0109 field 10 |
//! | PRIVATE_GROUP_PAYER_SET | the group, the wave; the payer or a manager; a manager's cap; at a non-zero cap no champion and `payUntilMs` | 0x2510, 0x2511, 0x2501, 0x1004 field 1; 0x010D field 2; 0x3153 0; 0x0109 field 3 |
//! | any | `ruUsed` past `maxWork` (`tx`) | 0x1009 | 0 |
//!
//! The same code at step 9, when the work bound fails, is inadmissible
//! and names header field 14. PENDING_CLAIM's own refusals are step 9's
//! too (`pending::admit`): 0x2101 naming header field 2, and 0x2903
//! naming field 1 and the item (CHAIN-SPEC §5.5).
//!
//! Every operation of rule version 1 has a handler here; `run` refuses any
//! other as unsupported, and `supports` lets a caller ask first.

use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::B32;
use chain_tx::header::TxHeader;
use chain_tx::ops::{Op, Scope};

use crate::consensus::RosterLists;
use crate::error::{ExecError, Fail};
use crate::params::{Block, Params};
use crate::signer::Signer;
use crate::tdh::TdhInputs;

pub mod ai;
pub mod ai_audit;
pub mod ai_channels;
pub mod ai_models;
pub mod ai_payments;
pub mod asset;
pub mod award;
pub mod batch;
pub(crate) mod batch_trial;
pub mod beyond;
pub(crate) mod champion_anchor;
pub mod champion_governance;
pub mod champion_lifecycle;
pub mod champions;
pub mod curation;
pub mod decisions;
pub mod delegation;
pub mod devices;
pub mod devnet;
pub mod escrow;
pub mod export_set;
pub mod grant;
pub mod groups;
pub mod handle;
pub mod identity;
pub mod identity_extras;
pub mod lifecycle;
pub mod market;
pub mod membership;
pub mod merges;
pub mod network;
pub mod nft;
pub mod nft_rights;
pub mod nonce_skip;
pub mod payout;
pub mod pending;
pub mod policy;
pub mod polls;
pub mod pool;
pub mod private_groups;
#[cfg(test)]
mod private_groups_vectors;
pub mod profile;
pub mod proposal;
pub mod proposal_actions;
pub mod ptdh;
pub mod r19_assets;
pub mod r19_bridge;
pub mod rating;
pub mod settlement;
pub(crate) mod shared_issuer;
pub(crate) mod shared_mandates;
pub mod sponsor;
pub mod standing;
pub mod statements;
pub mod transfer;
pub mod wave_rep;
pub mod waves;

/// What a handler reads besides state.
#[derive(Clone, Copy)]
pub struct Cx<'a> {
    pub header: &'a TxHeader,
    pub tx_id: &'a B32,
    pub signer: &'a Signer,
    pub block: &'a Block,
    pub params: &'a Params,
    /// The committed TDH lists (`tdh`).
    pub tdh: &'a dyn TdhInputs,
    /// The roster lists (8.1), each under its day's Roster record: the
    /// ones a block's sections read, in a block's TXS and in the pool's
    /// `NextSlot::tx` (`tx::execute_charged_in`). Elsewhere they are
    /// `NoRosters`, and a read stops the run.
    pub rosters: &'a dyn RosterLists,
    /// The transaction's meter: the handler adds its work to it as it goes
    /// (CHAIN-SPEC 5.4).
    pub meter: &'a crate::meter::Meter,
    /// Section 6's fee step, when one runs: PENDING_CLAIM reserves the
    /// claim's fee out of the claimed total (`FeeStep::claim_reservation`,
    /// 5.1).
    pub fee: Option<&'a crate::fees::FeeStep<'a>>,
    /// The block's entry-change ordinal (`Env::entry_ordinal`): VOTE_SET
    /// takes one for each entry it changes (P61 1.16).
    pub entry_ordinal: &'a crate::EntryOrdinal,
    /// The co-signers' addresses step 8 recovered and step 9 checked, in
    /// list order (`Signers::cosigners`): a control change's signers after
    /// entry 0 under the identity control rule (`control`). Empty for a
    /// transaction that carries none.
    pub cosigners: &'a [[u8; 20]],
    /// Entry 0's key address as step 8 proved it (`wallet_rules::
    /// derived_signers`), for a control change under the identity control
    /// rule: a wallet with a wallet policy signs by any of its policy's keys,
    /// which need not be the wallet. `None` for any other transaction.
    pub signer_key: Option<[u8; 20]>,
    /// From rule version 19 (`wallet_delegates`), each entry of the list as
    /// it signed, in list order, with its term, read before the envelope's
    /// writes (`wallet_delegates::signed`). Empty for a list with no
    /// keyType-3 or keyType-24 entry, and under a rule set that runs no
    /// delegates.
    pub signed: &'a [crate::wallet_delegates::Signed],
}

/// Whether this crate has a handler for the operation.
pub fn supports(op: &Op) -> bool {
    if matches!(op, Op::Devnet(_)) {
        return true;
    }
    matches!(
        op,
        Op::IdentityCreate(_)
            | Op::ProfileReplace(_)
            | Op::HandleClaim(_)
            | Op::NonceSkip(_)
            | Op::CapabilityGrant(_)
            | Op::CapabilityRevoke(_)
            | Op::RatingSet(_)
            | Op::MixedRequest(_)
            | Op::BalanceTransfer(_)
            | Op::PayoutSet(_)
            | Op::PendingClaim(_)
            | Op::SharedCreate(_)
            | Op::PolicySet(_)
            | Op::RecoveryStart(_)
            | Op::PolicyCancel(_)
            | Op::ProposalCreate(_)
            | Op::ProposalApprove(_)
            | Op::ProposalExecute(_)
            | Op::NetworkCreate(_)
            | Op::ProposalApprove2(_)
            | Op::ProposalExecute2(_)
            | Op::ProposalCreate2(_)
            | Op::ProposalApprove3(_)
            | Op::ProposalExecute3(_)
            | Op::IdentityKeep
            | Op::IdentityLeave
            | Op::AwardDeliverySet(_)
            | Op::AwardClaim(_)
            | Op::FeeSponsorSet(_)
            | Op::FeeSponsorRevoke(_)
            | Op::IdentityJoin(_)
            | Op::IdentityRemove(_)
            | Op::DelegationSet(_)
            | Op::DelegationRevoke(_)
            | Op::GroupCreate(_)
            | Op::GroupReplace(_)
            | Op::RoleGrant(_)
            | Op::RoleRevoke(_)
            | Op::WaveCreate(_)
            | Op::WavePolicyReplace(_)
            | Op::WaveClose(_)
            | Op::ModerationDecide(_)
            | Op::WavePauseSet(_)
            | Op::WavePauseRemove(_)
            | Op::DecisionOpen(_)
            | Op::SubmissionCreate(_)
            | Op::SubmissionWithdraw(_)
            | Op::VoteSet(_)
            | Op::PollCreate(_)
            | Op::PollBallotSet(_)
            | Op::SettlementRequest(_)
            | Op::VoteRelease(_)
            | Op::DecisionCreate(_)
            | Op::DecisionArchive(_)
            | Op::DecisionExportSet(_)
            | Op::SubmissionEdit(_)
            | Op::AssetCreate(_)
            | Op::AssetMint(_)
            | Op::AssetBurn(_)
            | Op::CollectionCreate(_)
            | Op::WorkCreate(_)
            | Op::ClassAdd(_)
            | Op::CreatorAccept(_)
            | Op::NftMint(_)
            | Op::NftTransfer(_)
            | Op::NftBurn(_)
            | Op::ReceiptAccept(_)
            | Op::PowerRenounce(_)
            | Op::ContentSet(_)
            | Op::PowerCancel(_)
            | Op::ContentAccept(_)
            | Op::OrderCreate(_)
            | Op::OrderCancel(_)
            | Op::OrderFill(_)
            | Op::OrderFill2(..)
            | Op::PtdhGrant(_)
            | Op::PtdhRevoke(_)
            | Op::PtdhEndSet(_)
            | Op::PtdhRate(_)
            | Op::HandleRelease(_)
            | Op::IdentityExit(_)
            | Op::DelegationManagerSet(_)
            | Op::DelegationManagerRevoke(_)
            | Op::DelegationRenounce(_)
            | Op::ProfileStatementSet(_)
            | Op::ProfileStatementRemove(_)
            | Op::IdentityMerge(_)
            | Op::IdentityMergeStep(_)
            | Op::ProviderRegister(_)
            | Op::ProviderUpdate(_)
            | Op::ServingGrant(_)
            | Op::ModelRegister(_)
            | Op::ModelWithdraw(_)
            | Op::ChannelOpen(_)
            | Op::ChannelClaim(_)
            | Op::ChannelCloseCoop(_)
            | Op::ChampionCreate(_)
            | Op::ChampionUpdate(_)
            | Op::StoreRootSet(_)
            | Op::ChampionRelease(_)
            | Op::ChampionList(_)
            | Op::CurationCreate(_)
            | Op::CurationReplace(_)
            | Op::CurationClose(_)
            | Op::CurationEntrySet(_)
            | Op::CurationPostSet(_)
            | Op::MlsDeviceSet(_)
            | Op::MlsDeviceRemove(_)
            | Op::ApprovalProve(_)
            | Op::WalletDelegateSet(_)
            | Op::WalletDelegateRenounce(_)
            | Op::EscrowCreate(_)
            | Op::EscrowFund(_)
            | Op::EscrowRelease(_)
            | Op::EscrowRefund(_)
            | Op::EscrowCancel(_)
            // Rule version 18's batch payments (`batch`).
            | Op::BatchTransfer(_)
            | Op::ExternalCheckpointSubmit(_)
            | Op::ExternalInputSubmit(_)
            | Op::PrivateGroupCreate(_)
            | Op::KeyEpochCommit(_)
            | Op::KeyEpochProposal(_)
            | Op::KeyEpochRepair(_)
            | Op::PrivateGroupRestart(_)
            | Op::PrivateGroupPayerSet(_)
            // Rule version 18's bridge (P61 1.26), which row 18 opens.
            | Op::BridgeLock(_)
            | Op::BridgeBurn(_)
            | Op::BridgeRefund(_)
            | Op::DecisionExport(_)
            | Op::DeliveryJobFund(_)
            | Op::DeliveryFeeClaim(_)
            | Op::DeliveryJobSettle(_)
            // Rule version 19's pools (P61 "Pools"), which no row opens yet.
            | Op::PoolCreate(_)
            | Op::PoolAddLiquidity(_)
            | Op::PoolRemoveLiquidity(_)
            | Op::PoolSwap(_)
            // Rule version 9's wallet rules (proposed): `tx` runs them
            // through `wallet::run`, with step 9's judgement.
            | Op::PolicySet2(_)
            | Op::RecoveryStart2(_)
            | Op::WalletLock(_)
            // Rule version 12's validator seat.
            | Op::ValidatorSeatSet(_)
            // Rule version 17's PAYMENT_HOLD: `tx` runs it through
            // `wallet::run` and writes step 9's holds (`holds::apply`).
            | Op::PaymentHold(_)
    )
}

/// Earlier rules can decode delivery jobs without running them.
pub fn supports_in(op: &Op, rules: &chain_tx::Rules) -> bool {
    if chain_tx::delivery::OPS.contains(&op.code()) || matches!(op, Op::OrderFill2(..)) {
        return chain_tx::actions::active(rules) && rules.accepts_op(op.code(), op.version());
    }
    supports(op)
}

/// Runs the operation's handler. It adds its work beyond the operation's
/// base opWork to `cx.meter` as it goes (CHAIN-SPEC 5.4).
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, op: &Op) -> Result<(), Fail> {
    if !supports_in(op, &cx.params.rules) {
        return Err(Fail::Stop(ExecError::unsupported_op(op.code())));
    }
    match op {
        Op::IdentityCreate(o) => identity::create(s, cx, o),
        Op::BalanceTransfer(o) => transfer::transfer(s, cx, o),
        Op::PolicySet(o) => policy::policy_set(s, cx, o),
        Op::RecoveryStart(o) => policy::recovery_start(s, cx, o),
        Op::ProposalExecute(o) => proposal::execute(s, cx, o),
        Op::ProposalCreate(o) => proposal::create(s, cx, o),
        Op::RatingSet(o) => rating::set(s, cx, o),
        Op::SharedCreate(o) => policy::shared_create(s, cx, o),
        Op::PolicyCancel(o) => policy::policy_cancel(s, cx, o),
        Op::ProposalApprove(o) => proposal::approve(s, cx, o),
        // Rule version 15 (proposed): shared account rule changes by
        // proposal, and member approvals.
        Op::NetworkCreate(o) => network::create(s, cx, o),
        Op::ProposalApprove2(o) => network::approve(s, cx, o),
        Op::ProposalExecute2(id) => network::execute(s, cx, id),
        Op::ProposalCreate2(o) => proposal_actions::create2(s, cx, o),
        Op::ProposalApprove3(o) => proposal_actions::approve3(s, cx, o),
        Op::ProposalExecute3(o) => proposal_actions::execute3(s, cx, o),
        Op::PayoutSet(o) => payout::set(s, cx, o),
        Op::PendingClaim(o) => pending::claim(s, cx, o),
        Op::ProfileReplace(o) => profile::replace(s, cx, o),
        Op::HandleClaim(o) => handle::claim(s, cx, o),
        Op::NonceSkip(o) => nonce_skip::skip(s, cx, o),
        Op::CapabilityGrant(o) => grant::grant(s, cx, o),
        Op::CapabilityRevoke(o) => grant::revoke(s, cx, o),
        Op::IdentityKeep => crate::bindings::held::keep(s, cx),
        Op::IdentityLeave => crate::bindings::held::leave(s, cx),
        Op::AwardDeliverySet(o) => award::set(s, cx, o),
        Op::AwardClaim(o) => award::claim(s, cx, o),
        // P61 "Fee sponsors: rule version 11".
        Op::FeeSponsorSet(o) => sponsor::set(s, cx, o),
        Op::FeeSponsorRevoke(o) => sponsor::revoke(s, cx, o),
        Op::IdentityJoin(o) => membership::join(s, cx, o),
        Op::IdentityRemove(o) => membership::remove(s, cx, o),
        Op::DelegationSet(o) => delegation::set(s, cx, o),
        Op::DelegationRevoke(o) => delegation::revoke(s, cx, o),
        // Rule version 7 (P61 1.15, 1.16): one module a lane.
        Op::GroupCreate(o) => groups::group_create(s, cx, o),
        Op::GroupReplace(o) => groups::group_replace(s, cx, o),
        Op::RoleGrant(o) => groups::role_grant(s, cx, o),
        Op::RoleRevoke(o) => groups::role_revoke(s, cx, o),
        Op::WaveCreate(o) => waves::wave_create(s, cx, o),
        Op::WavePolicyReplace(o) => waves::wave_policy_replace(s, cx, o),
        Op::WaveClose(o) => waves::wave_close(s, cx, o),
        Op::ModerationDecide(o) => waves::moderation_decide(s, cx, o),
        Op::WavePauseSet(o) => decisions::pause_set(s, cx, o),
        Op::WavePauseRemove(o) => decisions::pause_remove(s, cx, o),
        Op::DecisionOpen(o) => decisions::decision_open(s, cx, o),
        Op::SubmissionCreate(o) => decisions::submission_create(s, cx, o),
        Op::SubmissionWithdraw(o) => decisions::submission_withdraw(s, cx, o),
        Op::VoteSet(o) => decisions::vote_set(s, cx, o),
        Op::PollCreate(o) => polls::poll_create(s, cx, o),
        Op::PollBallotSet(o) => polls::poll_ballot_set(s, cx, o),
        Op::SettlementRequest(o) => decisions::settlement_request(s, cx, o),
        Op::VoteRelease(o) => decisions::vote_release(s, cx, o),
        Op::DecisionCreate(o) => decisions::decision_create(s, cx, o),
        Op::DecisionArchive(o) => decisions::decision_archive(s, cx, o),
        // The decision export (P61 1.28, rule version 18).
        Op::DecisionExportSet(o) => export_set::set(s, cx, o).map(|_| ()),
        // Rule version 17's submission edits.
        Op::SubmissionEdit(o) => decisions::submission_edit(s, cx, o),
        // Rule version 12 (catalogue F.1): created assets.
        Op::AssetCreate(o) => asset::create(s, cx, o),
        Op::AssetMint(o) => asset::mint(s, cx, o),
        Op::AssetBurn(o) => asset::burn(s, cx, o),
        // Rule version 12 (catalogue NF1): the 6529 NFT.
        Op::CollectionCreate(o) => nft::collection_create(s, cx, o),
        Op::WorkCreate(o) => nft::work_create(s, cx, o),
        Op::ClassAdd(o) => {
            nft::class_add(s, cx, o)?;
            beyond::draft::legacy(s, cx, &o.work_id)
        }
        Op::CreatorAccept(o) => nft::creator_accept(s, cx, o),
        Op::NftMint(o) => nft::mint(s, cx, o),
        Op::NftTransfer(o) => nft::transfer(s, cx, o),
        Op::NftBurn(o) => nft::burn(s, cx, o),
        Op::ReceiptAccept(o) => nft::receipt_accept(s, cx, o),
        // Rule version 18: the 6529 NFT's content changes.
        Op::PowerRenounce(o) => nft::content::power_renounce(s, cx, o),
        Op::ContentSet(o) => nft::content::content_set(s, cx, o),
        Op::PowerCancel(o) => nft::content::power_cancel(s, cx, o),
        Op::ContentAccept(o) => nft::content::content_accept(s, cx, o),
        // Rule version 14 (catalogue NF2): the market; a fill is held for
        // the block's clearing step (`market::clear`).
        Op::OrderCreate(o) => market::order_create(s, cx, o),
        Op::OrderCancel(o) => market::order_cancel(s, cx, o),
        Op::OrderFill(o) => market::order_fill(s, cx, o),
        Op::OrderFill2(o, min) => market::order_fill2(s, cx, o, *min),
        // The pTDH row (P65 section 10); PTDH_RATE, a grantee rating as its
        // grantor (section 6), is `ptdh::rate`'s.
        Op::PtdhGrant(o) => ptdh::grant(s, cx, o),
        Op::PtdhRevoke(o) => ptdh::revoke(s, cx, o),
        Op::PtdhEndSet(o) => ptdh::end_set(s, cx, o),
        Op::PtdhRate(o) => crate::ptdh::rate::rate(s, cx, o),
        // Rule version 10's identity extras.
        Op::HandleRelease(o) => identity_extras::release(s, cx, o),
        Op::IdentityExit(o) => identity_extras::exit(s, cx, o),
        Op::DelegationManagerSet(o) => identity_extras::manager_set(s, cx, o),
        Op::DelegationManagerRevoke(o) => identity_extras::manager_revoke(s, cx, o),
        Op::DelegationRenounce(o) => identity_extras::renounce(s, cx, o),
        // Profile statements (D192).
        Op::ProfileStatementSet(o) => statements::set(s, cx, o),
        Op::ProfileStatementRemove(o) => statements::remove(s, cx, o),
        // Identity merges (P61, rule version 10).
        Op::IdentityMerge(o) => merges::merge(s, cx, o),
        Op::IdentityMergeStep(o) => merges::step(s, cx, o),
        // The AI row (P61 1.17).
        Op::ProviderRegister(o) => ai::register(s, cx, o),
        Op::ProviderUpdate(o) => ai::update(s, cx, o),
        Op::ServingGrant(o) => ai::grant(s, cx, o),
        // The model list (6529 AI's part A).
        Op::ModelRegister(o) => ai_models::register(s, cx, o),
        Op::ModelWithdraw(o) => ai_models::withdraw(s, cx, o),
        // 6529 AI's paid channels (rule version 15).
        Op::ChannelOpen(o) => ai_channels::open(s, cx, o),
        Op::ChannelClaim(o) => ai_channels::claim(s, cx, o),
        Op::ChannelCloseCoop(o) => ai_channels::close(s, cx, o),
        // Founder-run champions (rule version 17).
        Op::ChampionCreate(o) => champions::create(s, cx, o),
        Op::ChampionUpdate(o) => champions::update(s, cx, o),
        Op::StoreRootSet(o) => champions::store_root_set(s, cx, o),
        // Champion key creation (rule version 18).
        Op::ChampionRelease(o) => champions::release(s, cx, o),
        Op::ChampionList(o) => champions::list(s, cx, o),
        // Curation (P61 "Curation", proposed).
        Op::CurationCreate(o) => curation::create(s, cx, o),
        Op::CurationReplace(o) => curation::replace(s, cx, o),
        Op::CurationClose(o) => curation::close(s, cx, o),
        Op::CurationEntrySet(o) => curation::entry_set(s, cx, o),
        Op::CurationPostSet(o) => curation::post_set(s, cx, o),
        // Messaging devices (rule version 18).
        Op::MlsDeviceSet(o) => devices::set(s, cx, o),
        Op::MlsDeviceRemove(o) => devices::remove(s, cx, o),
        // Contract wallets' approvals (rule version 18, proposed).
        Op::ApprovalProve(o) => crate::approvals::prove(s, cx, o),
        // A contract wallet's delegate (rule version 19, proposed).
        Op::WalletDelegateSet(o) => crate::wallet_delegates::set(s, cx, o),
        Op::WalletDelegateRenounce(o) => crate::wallet_delegates::renounce(s, cx, o),
        // Escrow (P61 "Escrow: rule version 11").
        Op::EscrowCreate(o) => escrow::create(s, cx, o),
        Op::EscrowFund(o) => escrow::fund(s, cx, o),
        Op::EscrowRelease(o) => escrow::release(s, cx, o),
        Op::EscrowRefund(o) => escrow::refund(s, cx, o),
        Op::EscrowCancel(o) => escrow::cancel(s, cx, o),
        // Rule version 12: the identity's validator seat.
        Op::ValidatorSeatSet(o) => crate::validator_seat::set(s, cx, o),
        // Rule version 13 (P61 "Reading Ethereum by proof"): `eth::proof`.
        Op::ExternalCheckpointSubmit(o) => crate::eth::proof::checkpoint(s, cx, o),
        Op::ExternalInputSubmit(o) => crate::eth::proof::input(s, cx, o),
        // Rule version 18 (P61 "Batch payments"): `batch`.
        Op::BatchTransfer(o) => batch::batch(s, cx, o),
        // P61 "Private groups". The epoch key's commit and
        // proposal run in the key-epoch envelope (`crate::private_groups`),
        // never here: a handler sees KEY_EPOCH_COMMIT in its joiner form
        // alone.
        Op::PrivateGroupCreate(o) => private_groups::create(s, cx, o),
        Op::KeyEpochCommit(o) => private_groups::commit(s, cx, o),
        Op::KeyEpochRepair(o) => private_groups::repair(s, cx, o),
        Op::PrivateGroupRestart(o) => private_groups::restart(s, cx, o),
        Op::PrivateGroupPayerSet(o) => private_groups::payer_set(s, cx, o),
        Op::KeyEpochProposal(_) => {
            Err(Fail::Stop(ExecError::Invariant("an epoch key's proposal outside its envelope")))
        }
        // Rule version 18 (P61 1.26, "Bridge"): `bridge`.
        Op::BridgeLock(o) => crate::bridge::lock(s, cx, o),
        Op::BridgeBurn(o) => crate::bridge::burn(s, cx, o),
        Op::BridgeRefund(o) => crate::bridge::refund(s, cx, o),
        // The delivery settings control creation. Existing jobs can still end.
        Op::DecisionExport(o) => crate::jobs::export(s, cx, o),
        Op::DeliveryJobFund(o) => crate::jobs::fund(s, cx, o),
        Op::DeliveryFeeClaim(o) => crate::jobs::claim(s, cx, o),
        Op::DeliveryJobSettle(o) => crate::jobs::settle(s, cx, o),
        // Rule version 19 (P61 "Pools"): `pool`; the clearing step runs
        // after TXS, right after the market's (`pool::clear`).
        Op::Devnet(body) if body.is_rotation_v3() || body.is_voted_act_v4() => {
            Err(Fail::Stop(ExecError::Invariant("committee operation outside its charged transaction")))
        }
        Op::Devnet(body) if body.is_personal_act_v3() => {
            Err(Fail::Stop(ExecError::Invariant("personal ACT outside the direct fee driver")))
        }
        Op::Devnet(body) => devnet::run(s, cx, body),
        Op::PoolCreate(o) => pool::create(s, cx, o),
        Op::PoolAddLiquidity(o) => pool::add(s, cx, o),
        Op::PoolRemoveLiquidity(o) => pool::remove(s, cx, o),
        Op::PoolSwap(o) => pool::swap(s, cx, o),
        _ => Err(Fail::Stop(ExecError::unsupported_op(op.code()))),
    }
}

/// A grant that lists scopes admits an operation only on one of them
/// (P40 §2.4): 0x1005. A wallet signs under no grant. In rule version 1
/// no grant lists scopes (step 6, `Rules::grant_scopes`), so this never
/// refuses there.
///
/// Where it runs: PROFILE_REPLACE checks the scope before its own checks
/// (Assumption: P40 gives it no place in their order). RATING_SET checks
/// it after the target check, which CHAIN-SPEC 5.5 puts right after
/// 0x2705 in place of P40's check 1, and before P40's check 2: the target
/// check runs as one unit, and the scope names the target it has
/// checked. No other handler a grant can list calls it in rule version
/// 1, since a grant lists only PROFILE_REPLACE and RATING_SET (1.3).
/// Assumption: a key's implicit rights (its own nonce skips and its own
/// revocation) take no scope, so their handlers don't call this.
pub(crate) fn check_scope(cx: &Cx<'_>, scope_keys: &[Scope]) -> Result<(), Fail> {
    if let Signer::SessionKey { grant, .. } = cx.signer {
        if !grant.scopes.is_empty() && !grant.scopes.iter().any(|s| scope_keys.contains(s)) {
            return Err(Fail::field(codes::OUT_OF_SCOPE, 0));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod testkit {
    //! A principal with a bound wallet and an enrolled session key, and the
    //! context a handler runs in.

    use chain_state::keys;
    use chain_state::State;
    use chain_tx::hash::{address_word, B32};
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{code, GRANTEE_KEY};

    use super::Cx;
    use crate::error::Fail;
    use crate::params::{Block, Env, Params};
    use crate::signer::Signer;
    use crate::tdh::HeldLists;
    use crate::typed::{put, AddressBinding, BoundAt, Capability, Principal, SessionKey};

    pub const P: B32 = [0xa1; 32];
    pub const ADDR: [u8; 20] = [0xa1; 20];
    pub const KEY: B32 = [0x5a; 32];
    pub const GRANT: B32 = [0x6a; 32];
    pub const TX_ID: B32 = [0x7d; 32];
    pub const BLOCK: Block = Block { height: 10, time_ms: 1_800_000_000_000 };

    /// P, with ADDR its one bound wallet.
    pub fn principal() -> Principal {
        Principal {
            kind: 1,
            status: 1,
            handle: "alice_1".into(),
            session_keys: 1,
            grants: 1,
            wallets: 1,
            ..Principal::default()
        }
    }

    pub fn live_grant() -> Capability {
        Capability {
            version: 1,
            grantor: P,
            grantee_kind: GRANTEE_KEY,
            grantee: KEY,
            ops: vec![code::PROFILE_REPLACE, code::RATING_SET],
            not_before: 0,
            expires_at: BLOCK.time_ms + 1_000_000,
            accept_mode: 1,
            status: Capability::ACTIVE,
            ..Capability::default()
        }
    }

    pub fn session_key() -> SessionKey {
        SessionKey {
            key_type: 2,
            public_key: vec![7; 32],
            grant_id: GRANT,
            status: SessionKey::ACTIVE,
            ..SessionKey::default()
        }
    }

    pub fn state() -> State {
        let mut s = State::new();
        put(&mut s, &keys::principal(&P), &principal()).unwrap();
        put(&mut s, &keys::address_binding(&ADDR), &AddressBinding { principal_id: P, via: 1, ..Default::default() })
            .unwrap();
        put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: ADDR }).unwrap();
        put(&mut s, &keys::session_key(&P, &KEY), &session_key()).unwrap();
        put(&mut s, &keys::capability(&GRANT), &live_grant()).unwrap();
        s
    }

    pub fn wallet_header() -> TxHeader {
        TxHeader { principal: P, key_type: 1, key_id: address_word(&ADDR), ..TxHeader::default() }
    }

    pub fn session_header() -> TxHeader {
        TxHeader { principal: P, key_type: 2, key_id: KEY, auth_ref: GRANT, ..TxHeader::default() }
    }

    pub fn wallet() -> Signer {
        Signer::Wallet { address: ADDR }
    }

    pub fn session(g: Capability) -> Signer {
        Signer::SessionKey { key_id: KEY, grant_id: GRANT, grant: Box::new(g) }
    }

    /// No TDH day held: every address reads as having no leaf.
    pub static NO_TDH: HeldLists = HeldLists::new();
    pub static PARAMS: std::sync::LazyLock<Params> = std::sync::LazyLock::new(Params::with_later_ops);
    /// The tests' entry-change ordinal; no handler test reads it.
    pub static NO_ORDINAL: crate::EntryOrdinal = crate::EntryOrdinal::new();

    pub fn env() -> Env<'static> {
        Env { block: BLOCK, params: &PARAMS, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL }
    }

    pub fn cx<'a>(header: &'a TxHeader, signer: &'a Signer, params: &'a Params) -> Cx<'a> {
        Cx {
            header,
            tx_id: &TX_ID,
            signer,
            block: &BLOCK,
            params,
            tdh: &NO_TDH,
            rosters: &crate::consensus::NoRosters,
            meter: &crate::meter::UNMETERED,
            fee: None,
            entry_ordinal: &NO_ORDINAL,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        }
    }

    /// The code of a rule failure; panics on success or a stop.
    pub fn code_of(r: Result<(), Fail>) -> u16 {
        match r {
            Err(Fail::Rule(r)) => r.code,
            other => panic!("not a rule failure: {other:?}"),
        }
    }

    /// The transaction `h` and `op` make, as admitted, signed by role 0
    /// alone: what step 9's signer resolution takes.
    pub fn admitted(h: &chain_tx::header::TxHeader, op: &chain_tx::ops::Op) -> chain_tx::envelope::Admitted {
        let sig = chain_tx::header::SigEntry { role: 0, key_type: h.key_type, sig: vec![], proof: vec![] };
        let tx = chain_tx::envelope::SignedTx {
            network_id: [0; 32],
            header: h.clone(),
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![sig],
        };
        chain_tx::envelope::Admitted { tx, op: op.clone(), tx_id: [0; 32], size: 0 }
    }

    /// A transaction of `op_type` for principal `p` signed by wallet
    /// `role0`, as admitted, for step 9's signer check: chain-tx's
    /// `resolve` reads its header and opType alone, so its body is a
    /// stand-in.
    pub fn admitted_by(p: &B32, op_type: u16, role0: &[u8; 20]) -> chain_tx::envelope::Admitted {
        let header = TxHeader { principal: *p, key_type: 1, key_id: address_word(role0), ..TxHeader::default() };
        let op = chain_tx::ops::Op::IdentityKeep;
        let sig = chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] };
        let tx = chain_tx::envelope::SignedTx {
            network_id: [0; 32],
            header,
            op_type,
            op_version: 1,
            body: op.to_value(),
            signatures: vec![sig],
        };
        chain_tx::envelope::Admitted { tx, op, tx_id: TX_ID, size: 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use crate::typed::Capability;
    use chain_state::Overlay;
    use chain_tx::ops::{CapabilityAccept, ProfileReplace};

    #[test]
    fn unsupported_operations_are_refused_not_run() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let op = Op::CapabilityAccept(CapabilityAccept { grant_id: [2; 32], expected_version: 1, accept: true });
        assert!(!supports(&op));
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &cx(&h, &w, &p), &op), Err(Fail::Stop(ExecError::unsupported_op(op.code()))));
        assert!(o.diff().is_empty());
        assert!(supports(&Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![] })));
    }

    /// Rule version 18's bridge (P61 1.26): each of its three is supported
    /// and `run` hands it to its handler, which refuses it at its own first
    /// check on a state with no line and no transfer (0x1002, field 1),
    /// where an unsupported operation stops the run.
    #[test]
    fn the_bridges_three_are_dispatched() {
        use chain_tx::bridge_ops::{BridgeBurn, BridgeLock, BridgeRefund};
        let s = state();
        let (h, p) = (wallet_header(), Params::with_later_ops());
        let w = Signer::PreIdentity { address: [0x44; 20] };
        for op in [
            Op::BridgeLock(BridgeLock { line_id: [3; 32], amount: 1, recipient: [4; 32] }),
            Op::BridgeBurn(BridgeBurn { line_id: [3; 32], amount: 1, recipient: [4; 32] }),
            Op::BridgeRefund(BridgeRefund { n: 1 }),
        ] {
            assert!(supports(&op), "0x{:04X}", op.code());
            let mut o = Overlay::new(&s);
            assert_eq!(run(&mut o, &cx(&h, &w, &p), &op), Err(Fail::field(codes::NOT_FOUND, 1)), "0x{:04X}", op.code());
            assert!(o.diff().is_empty());
        }
    }

    /// Rule version 19's pools (P61 "Pools"): each of the four is supported
    /// and `run` hands it to its handler, which refuses it at its first
    /// check on a state with no such asset or pool (0x1002, field 1).
    #[test]
    fn the_pools_four_are_dispatched() {
        use chain_tx::pool_ops::{PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap};
        let s = state();
        let (h, p) = (wallet_header(), Params::with_later_ops());
        let w = Signer::PreIdentity { address: [0x44; 20] };
        let (a, b) = ([3; 32], [4; 32]);
        for op in [
            Op::PoolCreate(PoolCreate { asset_a: a, asset_b: b, amount_a: 1, amount_b: 1, fee_bps: 30 }),
            Op::PoolAddLiquidity(PoolAddLiquidity { pool_id: a, max_a: 1, max_b: 1, min_shares: 1 }),
            Op::PoolRemoveLiquidity(PoolRemoveLiquidity { pool_id: a, shares: 1, min_a: 0, min_b: 0 }),
            Op::PoolSwap(PoolSwap { pool_id: a, asset_in: b, amount_in: 1, min_out: 1 }),
        ] {
            assert!(supports(&op), "0x{:04X}", op.code());
            let mut o = Overlay::new(&s);
            assert_eq!(run(&mut o, &cx(&h, &w, &p), &op), Err(Fail::field(codes::NOT_FOUND, 1)), "0x{:04X}", op.code());
            assert!(o.diff().is_empty());
        }
    }

    #[test]
    fn scopes_bind_only_a_grant_that_lists_them() {
        let (h, p) = (session_header(), Params::with_later_ops());
        let mine = Scope { object_kind: chain_tx::ids::kind::PRINCIPAL, object_id: P };
        let other = Scope { object_kind: chain_tx::ids::kind::PRINCIPAL, object_id: [2; 32] };
        let none = session(live_grant());
        assert_eq!(check_scope(&cx(&h, &none, &p), &[mine]), Ok(()));
        let scoped = session(Capability { scopes: vec![other], ..live_grant() });
        assert_eq!(code_of(check_scope(&cx(&h, &scoped, &p), &[mine])), codes::OUT_OF_SCOPE);
        let scoped = session(Capability { scopes: vec![other, mine], ..live_grant() });
        assert_eq!(check_scope(&cx(&h, &scoped, &p), &[mine]), Ok(()));
        let w = wallet();
        assert_eq!(check_scope(&cx(&wallet_header(), &w, &p), &[mine]), Ok(()));
    }
}
