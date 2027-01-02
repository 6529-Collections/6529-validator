//! Typed bodies of the operations the chain runs, and their schema rules
//! (the network P40 §6, §9.1, §10.1; CHAIN-SPEC 1.9-1.13 and 5.7, at
//! the reference). Schema rules read
//! only the body, the header and the rules, never state, so a verdict can
//! be cached.

use crate::ai_channels as ac;
use crate::ai_models as am;
use crate::ai_ops as ao;
use crate::approvals as apv;
use crate::asset_ops as aso;
use crate::bridge_ops as bo;
use crate::champion_keys as ck;
use crate::champions as ch;
use crate::codes::{self, Reject};
use crate::content_ops as cto;
use crate::curation as cu;
use crate::decision_ops as dops;
use crate::delivery_ops as dlo;
use crate::escrow as eo;
use crate::eth_ops as etho;
use crate::hash::{word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::identity_extras as ie;
use crate::ids::{self, kind};
use crate::market_ops as mo;
use crate::merges as mg;
use crate::mls_devices as md;
use crate::nft_ops as no;
use crate::pool_ops as plo;
use crate::private_groups as pg;
use crate::ptdh_ops as po;
use crate::rules::Rules;
use crate::schema::{registry, Form, Value};
use crate::shared::Policy;
use crate::sponsor as so;
use crate::statements as st;
use crate::text;
use crate::wallet_delegates as wd;
use crate::wave_ops as wo;

/// Operation codes (P40 §3.2, and CHAIN-SPEC's thirteen: 1.9-1.12's nine,
/// 1.13's two and 5.7's two).
pub mod code {
    pub const IDENTITY_CREATE: u16 = 0x0101;
    pub const PROFILE_REPLACE: u16 = 0x0102;
    pub const HANDLE_CLAIM: u16 = 0x0103;
    pub const ACCOUNT_CONTROL_CHANGE: u16 = 0x0104;
    pub const POLICY_SET: u16 = 0x0105;
    pub const RECOVERY_START: u16 = 0x0106;
    pub const PROPOSAL_CREATE: u16 = 0x0108;
    pub const PROPOSAL_APPROVE: u16 = 0x0109;
    pub const SHARED_CREATE: u16 = 0x010A;
    pub const POLICY_CANCEL: u16 = 0x010B;
    pub const PROPOSAL_EXECUTE: u16 = 0x010C;
    /// CHAIN-SPEC 5.7: a HELD identity's wallets.
    pub const IDENTITY_KEEP: u16 = 0x010D;
    pub const IDENTITY_LEAVE: u16 = 0x010E;
    /// CHAIN-SPEC 1.14, rule version 6: native membership.
    pub const IDENTITY_JOIN: u16 = 0x010F;
    pub const IDENTITY_REMOVE: u16 = 0x0110;
    pub const NONCE_SKIP: u16 = 0x0201;
    pub const CAPABILITY_GRANT: u16 = 0x0301;
    pub const CAPABILITY_ACCEPT: u16 = 0x0302;
    pub const CAPABILITY_REVOKE: u16 = 0x0303;
    /// P61 "Messaging devices and records" (rule version 18, proposed):
    /// messaging devices (`mls_devices`).
    pub const MLS_DEVICE_SET: u16 = 0x0210;
    pub const MLS_DEVICE_REMOVE: u16 = 0x0211;
    /// P61 1.15 and 1.16 (rule version 7): groups, roles, waves,
    /// moderation, decisions, entries, votes, polls and the count.
    pub const GROUP_CREATE: u16 = 0x0401;
    pub const GROUP_REPLACE: u16 = 0x0402;
    pub const ROLE_GRANT: u16 = 0x0403;
    pub const ROLE_REVOKE: u16 = 0x0404;
    pub const WAVE_CREATE: u16 = 0x0501;
    pub const WAVE_POLICY_REPLACE: u16 = 0x0502;
    pub const WAVE_CLOSE: u16 = 0x0503;
    pub const MODERATION_DECIDE: u16 = 0x0504;
    /// P61 "Curation" (proposed, opened by rule version 18's row): a
    /// wave's curations, named lists of its entries in an order its
    /// curators set.
    pub const CURATION_CREATE: u16 = 0x0505;
    pub const CURATION_REPLACE: u16 = 0x0506;
    pub const CURATION_CLOSE: u16 = 0x0507;
    pub const CURATION_ENTRY_SET: u16 = 0x0508;
    pub const CURATION_POST_SET: u16 = 0x0509;
    pub const DISCUSS: u16 = 0x05F0;
    /// P61 "Private groups" (`private_groups`), from P58's
    /// reserved row of module 0x05.
    pub const PRIVATE_GROUP_CREATE: u16 = 0x0510;
    pub const KEY_EPOCH_COMMIT: u16 = 0x0511;
    pub const KEY_EPOCH_PROPOSAL: u16 = 0x0512;
    pub const KEY_EPOCH_REPAIR: u16 = 0x0513;
    pub const PRIVATE_GROUP_RESTART: u16 = 0x0514;
    pub const PRIVATE_GROUP_PAYER_SET: u16 = 0x0515;
    pub const WAVE_PAUSE_SET: u16 = 0x0601;
    pub const WAVE_PAUSE_REMOVE: u16 = 0x0602;
    pub const DECISION_OPEN: u16 = 0x0603;
    pub const SUBMISSION_CREATE: u16 = 0x0604;
    pub const SUBMISSION_WITHDRAW: u16 = 0x0605;
    pub const VOTE_SET: u16 = 0x0606;
    pub const POLL_CREATE: u16 = 0x0607;
    pub const POLL_BALLOT_SET: u16 = 0x0608;
    pub const SETTLEMENT_REQUEST: u16 = 0x0609;
    pub const VOTE_RELEASE: u16 = 0x060A;
    /// P61 1.28 "Decision export": a decision's export settings (rule
    /// version 18).
    pub const DECISION_EXPORT_SET: u16 = 0x060B;
    /// P61 "Submission edits: rule version 17": an entry's author replaces
    /// its content within 15 minutes of its first submission (D248).
    pub const SUBMISSION_EDIT: u16 = 0x060C;
    pub const DECISION_CREATE: u16 = 0x0610;
    pub const DECISION_ARCHIVE: u16 = 0x0611;
    pub const RATING_SET: u16 = 0x0701;
    pub const MIXED_REQUEST: u16 = crate::mixed::MIXED_REQUEST;
    /// P65 (the pTDH row): proxy TDH, in block 0x08.
    pub const PTDH_GRANT: u16 = 0x0801;
    pub const PTDH_REVOKE: u16 = 0x0802;
    pub const PTDH_END_SET: u16 = 0x0803;
    pub const PTDH_RATE: u16 = 0x0804;
    pub const BALANCE_TRANSFER: u16 = 0x0901;
    pub const PAYOUT_SET: u16 = 0x0902;
    pub const PENDING_CLAIM: u16 = 0x0903;
    /// CHAIN-SPEC 1.13: award delivery.
    pub const AWARD_DELIVERY_SET: u16 = 0x0904;
    pub const AWARD_CLAIM: u16 = 0x0905;
    /// P61 "Batch payments" (rule version 18): one wallet pays 1 to 32
    /// addresses, all or nothing (`crate::batch`).
    pub const BATCH_TRANSFER: u16 = 0x0909;
    pub const FEE_SPONSOR_SET: u16 = 0x0A01;
    /// P61 "Fee sponsors: rule version 11": an allowance's end by its
    /// sponsor.
    pub const FEE_SPONSOR_REVOKE: u16 = 0x0A02;
    /// P61 "Escrow: rule version 11": escrow, P24's five operations.
    pub const ESCROW_CREATE: u16 = 0x0B01;
    pub const ESCROW_FUND: u16 = 0x0B02;
    pub const ESCROW_RELEASE: u16 = 0x0B03;
    pub const ESCROW_REFUND: u16 = 0x0B04;
    pub const ESCROW_CANCEL: u16 = 0x0B05;
    /// Rule version 12 (catalogue F.1): created assets, module 0x14.
    pub const ASSET_CREATE: u16 = 0x1401;
    pub const ASSET_MINT: u16 = 0x1402;
    pub const ASSET_BURN: u16 = 0x1403;
    /// Rule version 19 (P61 "Pools"): pools, module 0x15.
    pub const POOL_CREATE: u16 = 0x1501;
    pub const POOL_ADD_LIQUIDITY: u16 = 0x1502;
    pub const POOL_REMOVE_LIQUIDITY: u16 = 0x1503;
    pub const POOL_SWAP: u16 = 0x1504;
    /// Rule version 12 (catalogue NF1): the 6529 NFT's basic types,
    /// module 0x14.
    pub const COLLECTION_CREATE: u16 = 0x1405;
    pub const WORK_CREATE: u16 = 0x1407;
    pub const NFT_MINT: u16 = 0x1408;
    pub const NFT_TRANSFER: u16 = 0x1409;
    pub const NFT_BURN: u16 = 0x140A;
    pub const CREATOR_ACCEPT: u16 = 0x1410;
    pub const CLASS_ADD: u16 = 0x1411;
    /// The held sends (catalogue NF1.4): the recipient takes a receipt.
    pub const RECEIPT_ACCEPT: u16 = 0x1413;
    /// Rule version 13 (P61 "Reading Ethereum by proof"): P40's names,
    /// defined at opVersion 1.
    pub const EXTERNAL_CHECKPOINT_SUBMIT: u16 = 0x0D01;
    pub const EXTERNAL_INPUT_SUBMIT: u16 = 0x0D02;
    /// Rule version 18 (P61 1.31, "Decision export and delivery jobs"):
    /// the decision export and the delivery jobs, in the catalogue's
    /// module 0x0D.
    pub const MAIN_STAGE_SET: u16 = 0x0D08;
    pub const DECISION_EXPORT: u16 = 0x0D09;
    pub const DELIVERY_JOB_FUND: u16 = 0x0D0A;
    pub const DELIVERY_FEE_CLAIM: u16 = 0x0D0B;
    pub const DELIVERY_JOB_SETTLE: u16 = 0x0D0C;
    /// Rule version 18 (P61 1.26, "Bridge"): the bridge's three
    /// operations, the catalogue's module 0x13; 0x1303 stays reserved.
    pub const BRIDGE_LOCK: u16 = 0x1301;
    pub const BRIDGE_BURN: u16 = 0x1302;
    pub const BRIDGE_REFUND: u16 = 0x1304;
    /// Rule version 14 (catalogue NF2): the 6529 NFT market, module 0x14.
    pub const ORDER_CREATE: u16 = 0x140C;
    pub const ORDER_CANCEL: u16 = 0x140D;
    pub const ORDER_FILL: u16 = 0x140E;
    /// Rule version 18 (`content`; the catalogue's NF1 and NF3): a
    /// PROPOSE work's content changes, module 0x14, proposed. A power's
    /// renounce and its cancel, the EDIT power's offer of a new version and
    /// the freeze, and a holder's acceptance of a version.
    pub const POWER_RENOUNCE: u16 = 0x1406;
    pub const CONTENT_SET: u16 = 0x140B;
    pub const POWER_CANCEL: u16 = 0x1415;
    pub const CONTENT_ACCEPT: u16 = 0x1430;
    /// Rule version 6 (P61 1.14): NFTDelegation's records on the chain.
    pub const DELEGATION_SET: u16 = 0x0120;
    pub const DELEGATION_REVOKE: u16 = 0x0121;
    /// Rule version 10 (`identity_extras`): a wallet leaves at its own cost,
    /// a manager writes and deletes for its holder, a delegate renounces,
    /// and an identity gives up its handle.
    pub const IDENTITY_EXIT: u16 = 0x0112;
    /// Contract wallets' approvals (P61 "6529 Approvals v2 on Ethereum:
    /// rule version 18", proposed): `approvals`. Step 1 runs it only while
    /// approvalsContract is set (`approvals::runs`).
    pub const APPROVAL_PROVE: u16 = 0x0128;
    pub const DELEGATION_MANAGER_SET: u16 = 0x0122;
    pub const DELEGATION_MANAGER_REVOKE: u16 = 0x0123;
    pub const DELEGATION_RENOUNCE: u16 = 0x0124;
    pub const HANDLE_RELEASE: u16 = 0x0130;
    /// Profile statements (the catalogue's 0x0131 and 0x0132, D192):
    /// `statements`.
    pub const PROFILE_STATEMENT_SET: u16 = 0x0131;
    pub const PROFILE_STATEMENT_REMOVE: u16 = 0x0132;
    /// Identity merges (P61, rule version 10), from the identity groups'
    /// reserved block: `merges`.
    pub const IDENTITY_MERGE: u16 = 0x0113;
    pub const IDENTITY_MERGE_STEP: u16 = 0x0114;
    /// P61 1.17 (the AI row): 6529 AI's providers and their serving keys,
    /// in module 0x10.
    pub const PROVIDER_REGISTER: u16 = 0x1004;
    pub const PROVIDER_UPDATE: u16 = 0x1005;
    pub const SERVING_GRANT: u16 = 0x1009;
    /// 6529 AI's part A, the model list: an entry for a model or an agent
    /// image, and its withdrawal, in module 0x10.
    pub const MODEL_REGISTER: u16 = 0x1001;
    pub const MODEL_WITHDRAW: u16 = 0x1002;
    /// 6529 AI's paid channels (P61 "6529 AI's paid channels: rule
    /// version 15"), in module 0x10: `ai_channels`.
    pub const CHANNEL_OPEN: u16 = 0x1010;
    pub const CHANNEL_CLAIM: u16 = 0x1012;
    pub const CHANNEL_CLOSE_COOP: u16 = 0x1013;
    /// Founder-run champions (P61 "Founder-run champions: rule version
    /// 17", proposed), in the champions' module 0x11: `champions`.
    pub const CHAMPION_CREATE: u16 = 0x1101;
    pub const STORE_ROOT_SET: u16 = 0x1134;
    pub const CHAMPION_UPDATE: u16 = 0x1135;
    /// Champion key creation on the chain (P61 "Champion key creation on
    /// the chain: rule version 18", proposed), in the same module:
    /// `champion_keys`.
    pub const CHAMPION_LIST: u16 = 0x1136;
    pub const CHAMPION_RELEASE: u16 = 0x1137;
    /// Rule version 12 (`validator_seat`): the account that may
    /// hold the identity's validator seat.
    pub const VALIDATOR_SEAT_SET: u16 = 0x0141;
    /// Delayed large payments (P61, rule version 17): a wallet's hold of
    /// a payment, and its cancel (`holds`).
    pub const PAYMENT_HOLD: u16 = 0x0142;
}

/// IDENTITY_CREATE (P40 §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCreate {
    /// A 6529.io profile UUID to adopt; zero for a new identity.
    pub legacy_id: [u8; 16],
    /// Empty, or a handle.
    pub handle: String,
    /// Empty, or the CID of the profile document.
    pub profile_doc_cid: Vec<u8>,
}

/// IDENTITY_JOIN (CHAIN-SPEC 1.14): `wallet` joins the principal; it signs
/// too, as the JOINER entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityJoin {
    pub wallet: [u8; 20],
}

/// IDENTITY_REMOVE (CHAIN-SPEC 1.14): `wallet` leaves the principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRemove {
    pub wallet: [u8; 20],
}

/// PROFILE_REPLACE (P40 §6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileReplace {
    pub expected_version: u32,
    /// A CID, or empty to erase.
    pub doc_cid: Vec<u8>,
}

/// HANDLE_CLAIM (P40 §6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleClaim {
    pub handle: String,
    /// The principal's current handle, empty if none.
    pub expected_current: String,
}

/// Funds policies (P31 §2.5, P40 §2.4).
pub const FUNDS_ANY_BOUND: u8 = 1;
pub const FUNDS_ANCHOR_ONLY: u8 = 2;

/// ACCOUNT_CONTROL_CHANGE (P40 §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountControlChange {
    pub expected_anchor: [u8; 20],
    pub new_anchor: [u8; 20],
    pub expected_funds_policy: u8,
    pub new_funds_policy: u8,
}

/// NONCE_SKIP (P40 §6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonceSkip {
    pub key_id: B32,
    pub lane: u32,
    pub new_next: u64,
}

/// A capability scope (P40 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope {
    pub object_kind: u16,
    pub object_id: B32,
}

/// A grant budget (P40 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BudgetLimit {
    pub kind: u8,
    pub asset_id: B32,
    pub limit: u128,
}

/// BudgetLimit kinds (P40 §5.1).
pub mod budget {
    pub const REP: u8 = 1;
    pub const NIC: u8 = 2;
    pub const ASSET: u8 = 3;
    pub const FEE: u8 = 4;
    pub const FEE_CYCLE: u8 = 5;
}

/// Grantee kinds.
pub const GRANTEE_KEY: u8 = 1;
pub const GRANTEE_PRINCIPAL: u8 = 2;
/// Accept modes.
pub const ACCEPT_NONE: u8 = 1;
pub const ACCEPT_REQUIRED: u8 = 2;
/// Grant flag bit 0.
pub const FLAG_PROXY_USE: u16 = 1;

/// CAPABILITY_GRANT (P40 §6.6). Sets are held ascending, as CE carries them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityGrant {
    pub grantee_kind: u8,
    pub grantee: B32,
    pub grantee_key_type: u8,
    pub grantee_public_key: Vec<u8>,
    pub ops: Vec<u16>,
    pub flags: u16,
    pub scopes: Vec<Scope>,
    pub budgets: Vec<BudgetLimit>,
    pub not_before: u64,
    pub expires_at: u64,
    pub accept_mode: u8,
}

/// CAPABILITY_ACCEPT (P40 §6.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityAccept {
    pub grant_id: B32,
    pub expected_version: u32,
    /// True accepts, false rejects.
    pub accept: bool,
}

/// CAPABILITY_REVOKE (P40 §6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRevoke {
    pub grant_id: B32,
    pub expected_version: u32,
    /// Zero when absent.
    pub p2p_seq_cutoff: u64,
}

/// Rating matters.
pub const MATTER_REP: u8 = 1;
pub const MATTER_NIC: u8 = 2;
/// Rating targets.
pub const TARGET_PRINCIPAL: u8 = 1;
pub const TARGET_WAVE: u8 = 2;

/// RATING_SET (P40 §9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatingSet {
    pub matter: u8,
    pub target_kind: u8,
    pub target: B32,
    pub category: B32,
    pub category_name: String,
    /// The new absolute rating.
    pub value: i64,
    pub prior_version: u64,
}

/// Recipient kinds, of BALANCE_TRANSFER and of a payout route (CHAIN-SPEC
/// 1.11 calls kind 1 ACCOUNT: a principal).
pub const RECIPIENT_PRINCIPAL: u8 = 1;
pub const RECIPIENT_ADDRESS: u8 = 2;

/// BALANCE_TRANSFER (P40 §10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceTransfer {
    pub asset_id: B32,
    pub amount: u128,
    pub recipient_kind: u8,
    pub recipient: B32,
    /// A docClass-5 commitment; zero when absent.
    pub memo: B32,
}

/// POLICY_CANCEL's kinds (CHAIN-SPEC 1.9): a pending weakening, a pending
/// recovery, or an open proposal; and under the identity control rule
/// (`Rules::control_rule`), a pending control change, `proposalId` its id.
pub const CANCEL_WEAKENING: u8 = 1;
pub const CANCEL_RECOVERY: u8 = 2;
pub const CANCEL_PROPOSAL: u8 = 3;
pub const CANCEL_CONTROL: u8 = 4;

/// POLICY_CANCEL (CHAIN-SPEC 1.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCancel {
    pub kind: u8,
    /// The proposal for kind 3, the control change for kind 4; zero
    /// otherwise.
    pub proposal_id: B32,
}

/// PROPOSAL_CREATE (CHAIN-SPEC 1.12): a proposal of the shared account
/// `account` to run `action`, a BALANCE_TRANSFER, until `expires_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalCreate {
    pub account: B32,
    pub expires_at: u64,
    /// 0x0901 BALANCE_TRANSFER, the one action of rule version 1.
    pub op_type: u16,
    pub action: BalanceTransfer,
}

/// PROPOSAL_APPROVE (CHAIN-SPEC 1.12): a batch of approvals, each a
/// wallet's secp256k1 signature, `r || s || v`, over
/// `shared::approve_digest`. CE carries each as `bytes` of at most 65;
/// step 6 asks exactly 65.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalApprove {
    pub proposal_id: B32,
    pub approvals: Vec<Vec<u8>>,
}

/// One REP read of PROPOSAL_EXECUTE (CHAIN-SPEC 1.12): a REP node of the
/// MONEY rule by its index, and an approver by its index in ApprovalAt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepRead {
    pub node: u8,
    pub approver: u32,
}

/// PROPOSAL_EXECUTE (CHAIN-SPEC 1.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalExecute {
    pub proposal_id: B32,
    /// Strictly ascending, as CE carries a set.
    pub rep_reads: Vec<RepRead>,
}

impl ProposalExecute {
    /// The handler's second check (1.12), given the MONEY rule of the
    /// policy in force and the proposal's `approvals`: each read names a
    /// REP node of the rule and an approver below `approvals`, else 0x1002
    /// naming field 2 and the read's 1-based position.
    pub fn check_reads(&self, money_rule: &[crate::shared::PolicyNode], approvals: u32) -> Result<(), Reject> {
        for (j, r) in self.rep_reads.iter().enumerate() {
            let rep = money_rule.get(usize::from(r.node)).is_some_and(|n| crate::shared::node::REP.contains(&n.op));
            if !rep || r.approver >= approvals {
                return Err(Reject::field(codes::NOT_FOUND, 2, j as u32 + 1));
            }
        }
        Ok(())
    }
}

/// One share of a payout route (CHAIN-SPEC 1.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PayoutRecipient {
    /// RECIPIENT_PRINCIPAL (an account) or RECIPIENT_ADDRESS.
    pub kind: u8,
    /// A principal, or an address word.
    pub id: B32,
    /// The share in basis points; a route's shares sum to `BPS_WHOLE`.
    pub bps: u16,
}

/// A whole amount, in basis points.
pub const BPS_WHOLE: u32 = 10_000;

/// PAYOUT_SET (CHAIN-SPEC 1.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutSet {
    /// Zero for the account's default route, else the validator key whose
    /// route this sets.
    pub validator_key_id: B32,
    /// Ascending by (kind, id). Empty sets the route back to the account
    /// itself.
    pub recipients: Vec<PayoutRecipient>,
}

/// PENDING_CLAIM (CHAIN-SPEC 1.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingClaim {
    /// The pending credits claimed, held ascending as CE carries a set.
    pub pending_ids: Vec<B32>,
}

impl PendingClaim {
    /// Admission step 9's check of the items (CHAIN-SPEC 1.10), which reads
    /// state: each id names a pending credit whose recipient is the
    /// claiming address, role 0's (`Admitted::signer_address`), and the
    /// block's time `now_ms` is before its `expiresMs` (at or after it,
    /// 0x2903: the spec lane's ruling of 2026-11-08). `item` gives
    /// `Pending[id]`'s recipient and `expiresMs`, or `None` when no such
    /// credit exists. The first id that fails is refused 0x2903 with body
    /// field 1 and the id's 1-based position, so a claim that passes cannot
    /// fail in its handler but for its work (0x1009).
    pub fn check_items(
        &self,
        claimant: &[u8; 20],
        now_ms: u64,
        mut item: impl FnMut(&B32) -> Option<([u8; 20], u64)>,
    ) -> Result<(), Reject> {
        for (j, id) in self.pending_ids.iter().enumerate() {
            match item(id) {
                Some((recipient, expires_ms)) if recipient == *claimant && now_ms < expires_ms => {}
                _ => return Err(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, j as u32 + 1)),
            }
        }
        Ok(())
    }

    /// Admission step 9's check of the principal (CHAIN-SPEC 1.10, 5.7's
    /// signer resolution): zero only while the claiming address is unbound.
    /// On a bound address it is refused 0x2101 ADDRESS_BOUND, naming header
    /// field 2, the principal it should carry (5.7). A claim with a
    /// principal is checked as any wallet's: the address must be bound to
    /// that principal (0x0205).
    pub fn check_principal(h: &TxHeader, address_bound: bool) -> Result<(), Reject> {
        check_zero_principal(h, address_bound)
    }
}

/// AwardDelivery's modes (CHAIN-SPEC 1.13): AUTO, the default, pays an
/// account's awards out at each settle; CLAIM keeps them until claimed.
pub const MODE_AUTO: u8 = 1;
pub const MODE_CLAIM: u8 = 2;

/// AWARD_DELIVERY_SET (CHAIN-SPEC 1.13): `AwardDeliverySetBody(uint8
/// mode)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwardDeliverySet {
    pub mode: u8,
}

/// AWARD_CLAIM (CHAIN-SPEC 1.13): `AwardClaimBody(uint128 amount, uint16
/// maxCredits)`, `amount` 0 for all of the claimable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwardClaim {
    pub amount: u128,
    pub max_credits: u16,
}

impl AwardClaim {
    /// The amount claimed from `claimable`: `amount`, or all of it when
    /// `amount` is 0. Step 9 refuses an `amount` above `claimable` with
    /// 0x1007 INSUFFICIENT_BALANCE, naming body field 1 (1.13).
    pub fn claimed(&self, claimable: u128) -> Result<u128, Reject> {
        match self.amount {
            0 => Ok(claimable),
            a if a <= claimable => Ok(a),
            _ => Err(Reject::field(codes::INSUFFICIENT_BALANCE, 1, 0)),
        }
    }

    /// Step 9's credit check (1.13): the credits the default route in force
    /// makes for the claimed amount, as chain-econ counts them, at most
    /// `maxCredits`, else 0x2907 CLAIM_CREDITS_EXCEEDED naming body field
    /// 2.
    pub fn check_credits(&self, counted: u32) -> Result<(), Reject> {
        if counted > u32::from(self.max_credits) {
            return Err(Reject::field(codes::CLAIM_CREDITS_EXCEEDED, 2, 0));
        }
        Ok(())
    }
}

/// Step 9's check of a principal-zero transaction (CHAIN-SPEC 1.10, 1.13,
/// 5.7's signer resolution) for PENDING_CLAIM, AWARD_DELIVERY_SET and
/// AWARD_CLAIM, an address account's operations: zero only while the
/// signing address is unbound. On a bound address it is refused 0x2101
/// ADDRESS_BOUND, naming header field 2, the principal it should carry.
pub fn check_zero_principal(h: &TxHeader, address_bound: bool) -> Result<(), Reject> {
    if h.principal == ZERO32 && address_bound {
        return Err(Reject::header(codes::ADDRESS_BOUND, 2));
    }
    Ok(())
}

/// The operations an address account's wallet signs with principal zero:
/// its pending credits and its awards (1.10, 1.13).
pub const ADDRESS_ACCOUNT_OPS: [u16; 3] = [code::PENDING_CLAIM, code::AWARD_DELIVERY_SET, code::AWARD_CLAIM];

/// A delegation's scope (P61 1.14): an identity's record, whose holder is
/// a principal and which covers every wallet bound to it, or a wallet's,
/// whose holder is the wallet's address word, as NFTDelegation's delegator.
pub const SCOPE_IDENTITY: u8 = 1;
pub const SCOPE_ADDRESS: u8 = 2;

/// NFTDelegation's collection that stands for every collection.
pub const ALL_COLLECTIONS: [u8; 20] = [0x88; 20];

/// NFTDelegation's use cases (P61 1.14): 1 all, 2 minting and allowlists,
/// 3 airdrops, 4 to 17 the rest 6529.io names, 997 the primary address,
/// 998 a sub-delegation. 999, consolidation, is membership on the chain,
/// never a delegation.
pub mod use_case {
    pub const ALL: u16 = 1;
    pub const MINTING: u16 = 2;
    pub const AIRDROPS: u16 = 3;
    pub const LAST_NAMED: u16 = 17;
    pub const PRIMARY_ADDRESS: u16 = 997;
    pub const SUB_DELEGATION: u16 = 998;

    /// A use case DELEGATION_SET may write: 1 to 17, 997 or 998.
    pub fn settable(u: u16) -> bool {
        matches!(u, ALL..=LAST_NAMED | PRIMARY_ADDRESS | SUB_DELEGATION)
    }

    /// A use case DELEGATION_REVOKE may name: 1 to 998, so every record
    /// the import wrote can be revoked.
    pub fn revocable(u: u16) -> bool {
        (ALL..=SUB_DELEGATION).contains(&u)
    }

    /// A use case a manager may write (DELEGATION_MANAGER_SET, the identity
    /// extras): 2 to 16, never 1 (all), 17, a 997 or a 998 record.
    pub fn manager_settable(u: u16) -> bool {
        (MINTING..LAST_NAMED).contains(&u)
    }

    /// A use case a manager may delete (DELEGATION_MANAGER_REVOKE, rule
    /// version 9): 1 to 996, every imported record but a 997 or a 998.
    pub fn manager_revocable(u: u16) -> bool {
        (ALL..PRIMARY_ADDRESS).contains(&u)
    }
}

/// DELEGATION_SET (P61 1.14): `DelegationSetBody(address collection,
/// address delegate, uint16 useCase, uint8 allTokens, bytes32 tokenId,
/// uint64 expiry)`. The record is the signing wallet's (principal zero,
/// scope 2) or the identity's (principal p, scope 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegationSet {
    /// A contract, or `ALL_COLLECTIONS`.
    pub collection: [u8; 20],
    pub delegate: [u8; 20],
    pub use_case: u16,
    /// 1 every token (`token_id` zero), 0 the one token `token_id`.
    pub all_tokens: u8,
    /// NFTDelegation's uint256 token id, big-endian.
    pub token_id: B32,
    /// NFTDelegation's expiry, Unix seconds; any value.
    pub expiry: u64,
}

/// DELEGATION_REVOKE (P61 1.14): `DelegationRevokeBody(uint8 scope,
/// bytes32 holder, address collection, address delegate, uint16 useCase,
/// uint8 allTokens, bytes32 tokenId)`, the record's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegationRevoke {
    pub scope: u8,
    /// A principal for scope 1, a wallet's address word for scope 2.
    pub holder: B32,
    pub collection: [u8; 20],
    pub delegate: [u8; 20],
    pub use_case: u16,
    pub all_tokens: u8,
    pub token_id: B32,
}

impl DelegationRevoke {
    /// The record's key from a body's seven fields: DELEGATION_REVOKE's,
    /// and rule version 10's DELEGATION_MANAGER_REVOKE's and
    /// DELEGATION_RENOUNCE's, which carry the same.
    fn from_fields(f: &[Value]) -> Option<DelegationRevoke> {
        Some(DelegationRevoke {
            scope: u(f.first()?)?.try_into().ok()?,
            holder: b32(f.get(1)?)?,
            collection: f.get(2)?.as_bytes()?.try_into().ok()?,
            delegate: f.get(3)?.as_bytes()?.try_into().ok()?,
            use_case: u(f.get(4)?)?.try_into().ok()?,
            all_tokens: u(f.get(5)?)?.try_into().ok()?,
            token_id: b32(f.get(6)?)?,
        })
    }
}

/// A decoded body of an operation the chain runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    IdentityCreate(IdentityCreate),
    ProfileReplace(ProfileReplace),
    HandleClaim(HandleClaim),
    AccountControlChange(AccountControlChange),
    NonceSkip(NonceSkip),
    CapabilityGrant(CapabilityGrant),
    CapabilityAccept(CapabilityAccept),
    CapabilityRevoke(CapabilityRevoke),
    RatingSet(RatingSet),
    BalanceTransfer(BalanceTransfer),
    PolicySet(Policy),
    RecoveryStart(Policy),
    SharedCreate(Policy),
    PolicyCancel(PolicyCancel),
    /// Rule version 9 (proposed, `wallet_rules`): POLICY_SET at opVersion 2,
    /// an address account's Policy version 2.
    PolicySet2(crate::wallet_rules::WalletPolicy),
    /// RECOVERY_START at opVersion 2, with its `starters`.
    RecoveryStart2(crate::wallet_rules::RecoveryStart2),
    /// WALLET_LOCK (0x0140).
    WalletLock(crate::wallet_rules::WalletLock),
    /// VALIDATOR_SEAT_SET (0x0141, rule version 12).
    ValidatorSeatSet(crate::validator_seat::ValidatorSeatSet),
    ProposalCreate(ProposalCreate),
    ProposalApprove(ProposalApprove),
    ProposalExecute(ProposalExecute),
    /// Rule version 15 (proposed, `proposal_actions`): PROPOSAL_CREATE at
    /// opVersion 2, the catalogue's N3.9 form with an action of a listed
    /// pair.
    NetworkCreate(crate::network::NetworkCreate),
    ProposalApprove2(crate::network::ProposalApprove2),
    ProposalExecute2(B32),
    ProposalCreate2(Box<crate::proposal_actions::ProposalCreate2>),
    /// PROPOSAL_APPROVE at opVersion 3, a member approval.
    ProposalApprove3(Box<crate::proposal_actions::ProposalApprove3>),
    /// PROPOSAL_EXECUTE at opVersion 3, which names its pair.
    ProposalExecute3(crate::proposal_actions::ProposalExecute3),
    PayoutSet(PayoutSet),
    PendingClaim(PendingClaim),
    AwardDeliverySet(AwardDeliverySet),
    AwardClaim(AwardClaim),
    // Fee sponsors (P61 "Fee sponsors: rule version 11"): `sponsor`'s
    // bodies.
    FeeSponsorSet(Box<so::FeeSponsorSet>),
    FeeSponsorRevoke(so::FeeSponsorRevoke),
    /// IDENTITY_KEEP (CHAIN-SPEC 5.7): a senior wallet of a HELD identity
    /// asks to keep it, with the wallets of its cluster. Empty body.
    IdentityKeep,
    /// IDENTITY_LEAVE (CHAIN-SPEC 5.7): a wallet leaves a HELD identity with
    /// its own holdings. Empty body.
    IdentityLeave,
    /// IDENTITY_JOIN (CHAIN-SPEC 1.14).
    IdentityJoin(IdentityJoin),
    /// IDENTITY_REMOVE (CHAIN-SPEC 1.14).
    IdentityRemove(IdentityRemove),
    DelegationSet(DelegationSet),
    DelegationRevoke(DelegationRevoke),
    // Rule version 7 (P61 1.15, 1.16): `wave_ops`' bodies.
    GroupCreate(wo::GroupCreate),
    GroupReplace(wo::GroupReplace),
    RoleGrant(wo::RoleGrant),
    RoleRevoke(wo::RoleRevoke),
    WaveCreate(wo::WaveCreate),
    WavePolicyReplace(Box<wo::WavePolicyReplace>),
    WaveClose(wo::WaveClose),
    ModerationDecide(wo::ModerationDecide),
    WavePauseSet(wo::WavePauseSet),
    WavePauseRemove(wo::WavePauseRemove),
    DecisionOpen(wo::DecisionOpen),
    SubmissionCreate(wo::SubmissionCreate),
    SubmissionWithdraw(wo::SubmissionWithdraw),
    VoteSet(wo::VoteSet),
    PollCreate(wo::PollCreate),
    PollBallotSet(wo::PollBallotSet),
    SettlementRequest(wo::SettlementRequest),
    VoteRelease(wo::VoteRelease),
    DecisionCreate(Box<wo::DecisionCreate>),
    DecisionArchive(wo::DecisionArchive),
    // Rule version 18 (P61 1.28 "Decision export").
    DecisionExportSet(wo::DecisionExportSet),
    // Rule version 17 (P61, "Submission edits: rule version 17").
    SubmissionEdit(wo::SubmissionEdit),
    // P61 "Curation" (proposed): `curation`'s bodies.
    CurationCreate(cu::CurationCreate),
    CurationReplace(cu::CurationReplace),
    CurationClose(cu::CurationClose),
    CurationEntrySet(cu::CurationEntrySet),
    CurationPostSet(cu::CurationPostSet),
    // Rule version 12 (catalogue F.1): `asset_ops`' bodies.
    AssetCreate(aso::AssetCreate),
    AssetMint(aso::AssetMint),
    AssetBurn(aso::AssetBurn),
    // Rule version 19 (P61 "Pools"): `pool_ops`' bodies.
    Devnet(crate::devnet::Body),
    PoolCreate(plo::PoolCreate),
    PoolAddLiquidity(plo::PoolAddLiquidity),
    PoolRemoveLiquidity(plo::PoolRemoveLiquidity),
    PoolSwap(plo::PoolSwap),
    // Rule version 12 (catalogue NF1): `nft_ops`' bodies.
    CollectionCreate(no::CollectionCreate),
    WorkCreate(Box<no::WorkCreate>),
    ClassAdd(Box<no::ClassAdd>),
    CreatorAccept(no::CreatorAccept),
    NftMint(no::NftMint),
    NftTransfer(no::NftTransfer),
    NftBurn(no::NftBurn),
    ReceiptAccept(no::ReceiptAccept),
    // Rule version 14 (catalogue NF2): `market_ops`' bodies.
    OrderCreate(Box<mo::OrderCreate>),
    OrderCancel(mo::OrderCancel),
    OrderFill(Box<mo::OrderFill>),
    OrderFill2(Box<mo::OrderFill>, u128),
    // Rule version 18 (`content`): `content_ops`' bodies.
    PowerRenounce(cto::PowerRenounce),
    ContentSet(cto::ContentSet),
    PowerCancel(cto::PowerCancel),
    ContentAccept(cto::ContentAccept),
    // The pTDH row (P65): `ptdh_ops`' bodies.
    PtdhGrant(Box<po::PtdhGrant>),
    PtdhRevoke(po::PtdhRevoke),
    PtdhEndSet(po::PtdhEndSet),
    PtdhRate(po::PtdhRate),
    // Rule version 10 (`identity_extras`). The manager's revoke and the
    // delegate's renounce carry DELEGATION_REVOKE's fields.
    HandleRelease(ie::HandleRelease),
    IdentityExit(ie::IdentityExit),
    DelegationManagerSet(ie::DelegationManagerSet),
    DelegationManagerRevoke(DelegationRevoke),
    DelegationRenounce(DelegationRevoke),
    // Profile statements (D192): `statements`' bodies.
    ProfileStatementSet(st::ProfileStatementSet),
    ProfileStatementRemove(st::ProfileStatementRemove),
    // Identity merges (P61, rule version 10): `merges`' bodies.
    IdentityMerge(mg::IdentityMerge),
    IdentityMergeStep(mg::IdentityMergeStep),
    // The AI row (P61 1.17): `ai_ops`' bodies.
    ProviderRegister(ao::ProviderRegister),
    ProviderUpdate(ao::ProviderUpdate),
    ServingGrant(ao::ServingGrant),
    // The model list (6529 AI's part A): `ai_models`' bodies.
    ModelRegister(Box<am::ModelRegister>),
    ModelWithdraw(am::ModelWithdraw),
    // 6529 AI's paid channels (rule version 15): `ai_channels`' bodies.
    ChannelOpen(ac::ChannelOpen),
    ChannelClaim(ac::ChannelClaim),
    ChannelCloseCoop(ac::ChannelCloseCoop),
    // Founder-run champions (rule version 17): `champions`' bodies.
    ChampionCreate(ch::ChampionCreate),
    StoreRootSet(ch::StoreRootSet),
    ChampionUpdate(ch::ChampionUpdate),
    // Champion key creation (rule version 18): `champion_keys`' bodies.
    ChampionList(Box<ck::ChampionList>),
    ChampionRelease(ck::ChampionRelease),
    // Messaging devices (rule version 18): `mls_devices`' bodies.
    MlsDeviceSet(md::MlsDeviceSet),
    MlsDeviceRemove(md::MlsDeviceRemove),
    // Contract wallets' approvals (rule version 18): `approvals`' body.
    ApprovalProve(apv::ApprovalProve),
    // A contract wallet's delegate (rule version 19): `wallet_delegates`'
    // bodies.
    WalletDelegateSet(wd::WalletDelegateSet),
    WalletDelegateRenounce(wd::WalletDelegateRenounce),
    // Escrow (P61 "Escrow: rule version 11"): `escrow`'s bodies.
    EscrowCreate(Box<eo::EscrowCreate>),
    EscrowFund(eo::EscrowFund),
    EscrowRelease(eo::EscrowRelease),
    EscrowRefund(eo::EscrowRefund),
    EscrowCancel(eo::EscrowCancel),
    // Rule version 13 (P61 "Reading Ethereum by proof"): `eth_ops`' bodies.
    ExternalCheckpointSubmit(etho::ExternalCheckpointSubmit),
    ExternalInputSubmit(etho::ExternalInputSubmit),
    // Rule version 18 (P61 1.26, "Bridge"): `bridge_ops`' bodies.
    BridgeLock(bo::BridgeLock),
    BridgeBurn(bo::BridgeBurn),
    BridgeRefund(bo::BridgeRefund),
    // Rule version 18 (P61 1.31, "Decision export and delivery jobs"):
    // `delivery_ops`' bodies.
    DecisionExport(dlo::DecisionExport),
    DeliveryJobFund(dlo::DeliveryJobFund),
    DeliveryFeeClaim(dlo::DeliveryFeeClaim),
    DeliveryJobSettle(dlo::DeliveryJobSettle),
    /// Delayed large payments (P61, rule version 17): PAYMENT_HOLD.
    PaymentHold(crate::holds::PaymentHold),
    /// Batch payments (P61, rule version 18): `crate::batch`'s body.
    BatchTransfer(crate::batch::BatchTransfer),
    MixedRequest(crate::mixed::MixedRequest),
    // P61 "Private groups": `private_groups`' bodies.
    PrivateGroupCreate(pg::PrivateGroupCreate),
    /// Boxed: the largest body, 204 bytes of fixed fields, would make
    /// every `Op` as large.
    KeyEpochCommit(Box<pg::KeyEpochCommit>),
    KeyEpochProposal(pg::KeyEpochProposal),
    KeyEpochRepair(pg::KeyEpochRepair),
    PrivateGroupRestart(pg::PrivateGroupRestart),
    PrivateGroupPayerSet(pg::PrivateGroupPayerSet),
}

// ------------------------------------------------------------ conversions

fn u(v: &Value) -> Option<u128> {
    v.as_uint()
}
fn b32(v: &Value) -> Option<B32> {
    v.as_b32()
}
fn s(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}
fn bytes(v: &Value) -> Option<Vec<u8>> {
    v.as_bytes().map(<[u8]>::to_vec)
}

impl Op {
    /// The operation code.
    pub fn code(&self) -> u16 {
        match self {
            Op::IdentityCreate(_) => code::IDENTITY_CREATE,
            Op::ProfileReplace(_) => code::PROFILE_REPLACE,
            Op::HandleClaim(_) => code::HANDLE_CLAIM,
            Op::AccountControlChange(_) => code::ACCOUNT_CONTROL_CHANGE,
            Op::NonceSkip(_) => code::NONCE_SKIP,
            Op::CapabilityGrant(_) => code::CAPABILITY_GRANT,
            Op::CapabilityAccept(_) => code::CAPABILITY_ACCEPT,
            Op::CapabilityRevoke(_) => code::CAPABILITY_REVOKE,
            Op::RatingSet(_) => code::RATING_SET,
            Op::BalanceTransfer(_) => code::BALANCE_TRANSFER,
            Op::PolicySet(_) => code::POLICY_SET,
            Op::RecoveryStart(_) => code::RECOVERY_START,
            Op::SharedCreate(_) => code::SHARED_CREATE,
            Op::PolicyCancel(_) => code::POLICY_CANCEL,
            Op::PolicySet2(_) => code::POLICY_SET,
            Op::RecoveryStart2(_) => code::RECOVERY_START,
            Op::WalletLock(_) => crate::wallet_rules::WALLET_LOCK,
            Op::ValidatorSeatSet(_) => code::VALIDATOR_SEAT_SET,
            Op::NetworkCreate(_) | Op::ProposalCreate(_) | Op::ProposalCreate2(_) => code::PROPOSAL_CREATE,
            Op::ProposalApprove2(_) | Op::ProposalApprove(_) | Op::ProposalApprove3(_) => code::PROPOSAL_APPROVE,
            Op::ProposalExecute2(_) | Op::ProposalExecute(_) | Op::ProposalExecute3(_) => code::PROPOSAL_EXECUTE,
            Op::PayoutSet(_) => code::PAYOUT_SET,
            Op::PendingClaim(_) => code::PENDING_CLAIM,
            Op::AwardDeliverySet(_) => code::AWARD_DELIVERY_SET,
            Op::AwardClaim(_) => code::AWARD_CLAIM,
            Op::FeeSponsorSet(_) => code::FEE_SPONSOR_SET,
            Op::FeeSponsorRevoke(_) => code::FEE_SPONSOR_REVOKE,
            Op::IdentityKeep => code::IDENTITY_KEEP,
            Op::IdentityLeave => code::IDENTITY_LEAVE,
            Op::IdentityJoin(_) => code::IDENTITY_JOIN,
            Op::IdentityRemove(_) => code::IDENTITY_REMOVE,
            Op::DelegationSet(_) => code::DELEGATION_SET,
            Op::DelegationRevoke(_) => code::DELEGATION_REVOKE,
            Op::GroupCreate(_) => code::GROUP_CREATE,
            Op::GroupReplace(_) => code::GROUP_REPLACE,
            Op::RoleGrant(_) => code::ROLE_GRANT,
            Op::RoleRevoke(_) => code::ROLE_REVOKE,
            Op::WaveCreate(_) => code::WAVE_CREATE,
            Op::WavePolicyReplace(_) => code::WAVE_POLICY_REPLACE,
            Op::WaveClose(_) => code::WAVE_CLOSE,
            Op::ModerationDecide(_) => code::MODERATION_DECIDE,
            Op::WavePauseSet(_) => code::WAVE_PAUSE_SET,
            Op::WavePauseRemove(_) => code::WAVE_PAUSE_REMOVE,
            Op::DecisionOpen(_) => code::DECISION_OPEN,
            Op::SubmissionCreate(_) => code::SUBMISSION_CREATE,
            Op::SubmissionWithdraw(_) => code::SUBMISSION_WITHDRAW,
            Op::VoteSet(_) => code::VOTE_SET,
            Op::PollCreate(_) => code::POLL_CREATE,
            Op::PollBallotSet(_) => code::POLL_BALLOT_SET,
            Op::SettlementRequest(_) => code::SETTLEMENT_REQUEST,
            Op::VoteRelease(_) => code::VOTE_RELEASE,
            Op::DecisionCreate(_) => code::DECISION_CREATE,
            Op::DecisionArchive(_) => code::DECISION_ARCHIVE,
            Op::DecisionExportSet(_) => code::DECISION_EXPORT_SET,
            Op::SubmissionEdit(_) => code::SUBMISSION_EDIT,
            Op::CurationCreate(_) => code::CURATION_CREATE,
            Op::CurationReplace(_) => code::CURATION_REPLACE,
            Op::CurationClose(_) => code::CURATION_CLOSE,
            Op::CurationEntrySet(_) => code::CURATION_ENTRY_SET,
            Op::CurationPostSet(_) => code::CURATION_POST_SET,
            Op::AssetCreate(_) => code::ASSET_CREATE,
            Op::AssetMint(_) => code::ASSET_MINT,
            Op::AssetBurn(_) => code::ASSET_BURN,
            Op::Devnet(body) => body.row().code,
            Op::PoolCreate(_) => code::POOL_CREATE,
            Op::PoolAddLiquidity(_) => code::POOL_ADD_LIQUIDITY,
            Op::PoolRemoveLiquidity(_) => code::POOL_REMOVE_LIQUIDITY,
            Op::PoolSwap(_) => code::POOL_SWAP,
            Op::CollectionCreate(_) => code::COLLECTION_CREATE,
            Op::WorkCreate(_) => code::WORK_CREATE,
            Op::ClassAdd(_) => code::CLASS_ADD,
            Op::CreatorAccept(_) => code::CREATOR_ACCEPT,
            Op::NftMint(_) => code::NFT_MINT,
            Op::NftTransfer(_) => code::NFT_TRANSFER,
            Op::NftBurn(_) => code::NFT_BURN,
            Op::ReceiptAccept(_) => code::RECEIPT_ACCEPT,
            Op::OrderCreate(_) => code::ORDER_CREATE,
            Op::OrderCancel(_) => code::ORDER_CANCEL,
            Op::OrderFill(_) => code::ORDER_FILL,
            Op::OrderFill2(..) => code::ORDER_FILL,
            Op::PowerRenounce(_) => code::POWER_RENOUNCE,
            Op::ContentSet(_) => code::CONTENT_SET,
            Op::PowerCancel(_) => code::POWER_CANCEL,
            Op::ContentAccept(_) => code::CONTENT_ACCEPT,
            Op::PtdhGrant(_) => code::PTDH_GRANT,
            Op::PtdhRevoke(_) => code::PTDH_REVOKE,
            Op::PtdhEndSet(_) => code::PTDH_END_SET,
            Op::PtdhRate(_) => code::PTDH_RATE,
            Op::HandleRelease(_) => code::HANDLE_RELEASE,
            Op::IdentityExit(_) => code::IDENTITY_EXIT,
            Op::DelegationManagerSet(_) => code::DELEGATION_MANAGER_SET,
            Op::DelegationManagerRevoke(_) => code::DELEGATION_MANAGER_REVOKE,
            Op::DelegationRenounce(_) => code::DELEGATION_RENOUNCE,
            Op::ProfileStatementSet(_) => code::PROFILE_STATEMENT_SET,
            Op::ProfileStatementRemove(_) => code::PROFILE_STATEMENT_REMOVE,
            Op::IdentityMerge(_) => code::IDENTITY_MERGE,
            Op::IdentityMergeStep(_) => code::IDENTITY_MERGE_STEP,
            Op::ProviderRegister(_) => code::PROVIDER_REGISTER,
            Op::ProviderUpdate(_) => code::PROVIDER_UPDATE,
            Op::ServingGrant(_) => code::SERVING_GRANT,
            Op::ModelRegister(_) => code::MODEL_REGISTER,
            Op::ModelWithdraw(_) => code::MODEL_WITHDRAW,
            Op::ChannelOpen(_) => code::CHANNEL_OPEN,
            Op::ChannelClaim(_) => code::CHANNEL_CLAIM,
            Op::ChannelCloseCoop(_) => code::CHANNEL_CLOSE_COOP,
            Op::ChampionCreate(_) => code::CHAMPION_CREATE,
            Op::StoreRootSet(_) => code::STORE_ROOT_SET,
            Op::ChampionUpdate(_) => code::CHAMPION_UPDATE,
            Op::ChampionList(_) => code::CHAMPION_LIST,
            Op::ChampionRelease(_) => code::CHAMPION_RELEASE,
            Op::MlsDeviceSet(_) => code::MLS_DEVICE_SET,
            Op::MlsDeviceRemove(_) => code::MLS_DEVICE_REMOVE,
            Op::ApprovalProve(_) => code::APPROVAL_PROVE,
            Op::WalletDelegateSet(_) => wd::WALLET_DELEGATE_SET,
            Op::WalletDelegateRenounce(_) => wd::WALLET_DELEGATE_RENOUNCE,
            Op::EscrowCreate(_) => code::ESCROW_CREATE,
            Op::EscrowFund(_) => code::ESCROW_FUND,
            Op::EscrowRelease(_) => code::ESCROW_RELEASE,
            Op::EscrowRefund(_) => code::ESCROW_REFUND,
            Op::EscrowCancel(_) => code::ESCROW_CANCEL,
            Op::ExternalCheckpointSubmit(_) => code::EXTERNAL_CHECKPOINT_SUBMIT,
            Op::ExternalInputSubmit(_) => code::EXTERNAL_INPUT_SUBMIT,
            Op::BridgeLock(_) => code::BRIDGE_LOCK,
            Op::BridgeBurn(_) => code::BRIDGE_BURN,
            Op::BridgeRefund(_) => code::BRIDGE_REFUND,
            Op::DecisionExport(_) => code::DECISION_EXPORT,
            Op::DeliveryJobFund(_) => code::DELIVERY_JOB_FUND,
            Op::DeliveryFeeClaim(_) => code::DELIVERY_FEE_CLAIM,
            Op::DeliveryJobSettle(_) => code::DELIVERY_JOB_SETTLE,
            Op::PaymentHold(_) => code::PAYMENT_HOLD,
            Op::BatchTransfer(_) => code::BATCH_TRANSFER,
            Op::MixedRequest(_) => code::MIXED_REQUEST,
            Op::PrivateGroupCreate(_) => code::PRIVATE_GROUP_CREATE,
            Op::KeyEpochCommit(_) => code::KEY_EPOCH_COMMIT,
            Op::KeyEpochProposal(_) => code::KEY_EPOCH_PROPOSAL,
            Op::KeyEpochRepair(_) => code::KEY_EPOCH_REPAIR,
            Op::PrivateGroupRestart(_) => code::PRIVATE_GROUP_RESTART,
            Op::PrivateGroupPayerSet(_) => code::PRIVATE_GROUP_PAYER_SET,
        }
    }

    /// The opVersion carried by the typed body. Work revisions and fill
    /// minima keep the version selected by the signed envelope.
    pub fn version(&self) -> u16 {
        match self {
            Op::Devnet(body) if body.work_version().is_some() => body.work_version().expect("work revision"),
            Op::OrderFill2(..) => 2,
            Op::Devnet(body) if body.is_basket_fill_v2() => 2,
            Op::Devnet(body)
                if body.row().code == crate::champion_lifecycle::CONSTITUTION
                    && crate::champion_lifecycle::text_v2_shape(body.value()) =>
            {
                crate::champion_lifecycle::TEXT_AMEND_VERSION
            }
            Op::Devnet(body) if body.is_rotation_v3() => crate::champion_governance::rotation::VERSION,
            Op::Devnet(body) if body.is_voted_act_v4() => crate::champion_lifecycle::VOTED_ACT_VERSION,
            Op::Devnet(body) if body.is_personal_act_v3() => crate::champion_lifecycle::PERSONAL_ACT_VERSION,
            Op::Devnet(body) if body.is_shared_mandate_v2() || body.is_vote_advance() => 2,
            Op::Devnet(body)
                if body.is_pool()
                    || body.is_class_add_v2()
                    || body.is_delivery()
                    || body.is_binding_release() && body.row().code == crate::binding_release::CANCEL =>
            {
                2
            }
            Op::PolicySet2(_) | Op::RecoveryStart2(_) => crate::wallet_rules::OP_VERSION_2,
            Op::NetworkCreate(_) | Op::ProposalApprove2(_) | Op::ProposalExecute2(_) => 2,
            Op::ProposalCreate2(_) => crate::proposal_actions::CREATE_VERSION,
            Op::ProposalApprove3(_) => crate::proposal_actions::APPROVE_VERSION,
            Op::ProposalExecute3(_) => crate::proposal_actions::EXECUTE_VERSION,
            _ => 1,
        }
    }

    pub(crate) fn high_fill(code: u16, version: u16, value: &Value) -> Option<Self> {
        match (code, version) {
            (code::ORDER_FILL, 2) => {
                let (min, common) = value.as_struct()?.split_last()?;
                if common.len() != 7 {
                    return None;
                }
                Some(Self::OrderFill2(Box::new(mo::OrderFill::from_fields(common)?), u(min)?))
            }
            (0x142c, 2) => crate::devnet::Body::basket_fill_v2(value).map(Self::Devnet),
            _ => None,
        }
    }

    /// Decode a body from the legacy table. Admission selects the newer
    /// work and fill revisions by their signed version before reaching here.
    pub fn from_value(op_type: u16, v: &Value) -> Option<Op> {
        use crate::proposal_actions as pa;
        use crate::wallet_rules as wr;
        let f = v.as_struct()?;
        Some(match op_type {
            // Rule version 15's forms (proposed), by their field counts:
            // CREATE opVersion 2's six, APPROVE opVersion 3's seven and
            // EXECUTE opVersion 3's three, where opVersion 1 carries four,
            // two and two. N3.9's NETWORK forms, APPROVE and EXECUTE at
            // opVersion 2, stay closed at rule version 15; the row that
            // opens them picks them here by something other than a field
            // count that one of these forms already has.
            code::PROPOSAL_CREATE
                if f.len() == 6
                    && f.get(2)?
                        .as_uint()
                        .and_then(|v| u16::try_from(v).ok())
                        .is_some_and(|c| crate::network::names((c, 1)).is_some()) =>
            {
                Op::NetworkCreate(crate::network::NetworkCreate::from_fields(f)?)
            }
            code::PROPOSAL_APPROVE
                if f.len() == 2 && f.get(1)?.as_list()?.first().is_some_and(|v| v.as_struct().is_some()) =>
            {
                Op::ProposalApprove2(crate::network::ProposalApprove2::from_fields(f)?)
            }
            code::PROPOSAL_EXECUTE if f.len() == 1 => Op::ProposalExecute2(f.first()?.as_b32()?),
            code::PROPOSAL_CREATE if f.len() == 6 => {
                Op::ProposalCreate2(Box::new(pa::ProposalCreate2::from_fields(f)?))
            }
            code::PROPOSAL_APPROVE if f.len() == 7 => {
                Op::ProposalApprove3(Box::new(pa::ProposalApprove3::from_fields(f)?))
            }
            code::PROPOSAL_EXECUTE if f.len() == 3 => Op::ProposalExecute3(pa::ProposalExecute3::from_fields(f)?),
            code::POLICY_SET if f.len() == 6 => Op::PolicySet2(wr::WalletPolicy::from_fields(f)?),
            code::RECOVERY_START if f.len() == 7 => Op::RecoveryStart2(wr::RecoveryStart2::from_fields(f)?),
            code::VALIDATOR_SEAT_SET => {
                Op::ValidatorSeatSet(crate::validator_seat::ValidatorSeatSet { account: b32(f.first()?)? })
            }
            wr::WALLET_LOCK if f.len() == 1 => {
                Op::WalletLock(wr::WalletLock { action: u(f.first()?)?.try_into().ok()? })
            }
            code::IDENTITY_CREATE => Op::IdentityCreate(IdentityCreate {
                legacy_id: f.first()?.as_bytes()?.try_into().ok()?,
                handle: s(f.get(1)?)?,
                profile_doc_cid: bytes(f.get(2)?)?,
            }),
            code::PROFILE_REPLACE => Op::ProfileReplace(ProfileReplace {
                expected_version: u(f.first()?)?.try_into().ok()?,
                doc_cid: bytes(f.get(1)?)?,
            }),
            code::HANDLE_CLAIM => {
                Op::HandleClaim(HandleClaim { handle: s(f.first()?)?, expected_current: s(f.get(1)?)? })
            }
            code::ACCOUNT_CONTROL_CHANGE => Op::AccountControlChange(AccountControlChange {
                expected_anchor: f.first()?.as_bytes()?.try_into().ok()?,
                new_anchor: f.get(1)?.as_bytes()?.try_into().ok()?,
                expected_funds_policy: u(f.get(2)?)?.try_into().ok()?,
                new_funds_policy: u(f.get(3)?)?.try_into().ok()?,
            }),
            code::CAPABILITY_ACCEPT => Op::CapabilityAccept(CapabilityAccept {
                grant_id: b32(f.first()?)?,
                expected_version: u(f.get(1)?)?.try_into().ok()?,
                accept: f.get(2)?.as_bool()?,
            }),
            code::NONCE_SKIP => Op::NonceSkip(NonceSkip {
                key_id: b32(f.first()?)?,
                lane: u(f.get(1)?)?.try_into().ok()?,
                new_next: u(f.get(2)?)?.try_into().ok()?,
            }),
            code::CAPABILITY_GRANT => {
                let scopes = f.get(6)?.as_list()?;
                let budgets = f.get(7)?.as_list()?;
                Op::CapabilityGrant(CapabilityGrant {
                    grantee_kind: u(f.first()?)?.try_into().ok()?,
                    grantee: b32(f.get(1)?)?,
                    grantee_key_type: u(f.get(2)?)?.try_into().ok()?,
                    grantee_public_key: bytes(f.get(3)?)?,
                    ops: f.get(4)?.as_list()?.iter().map(|x| u(x)?.try_into().ok()).collect::<Option<_>>()?,
                    flags: u(f.get(5)?)?.try_into().ok()?,
                    scopes: scopes
                        .iter()
                        .map(|x| {
                            let sf = x.as_struct()?;
                            Some(Scope { object_kind: u(sf.first()?)?.try_into().ok()?, object_id: b32(sf.get(1)?)? })
                        })
                        .collect::<Option<_>>()?,
                    budgets: budgets
                        .iter()
                        .map(|x| {
                            let bf = x.as_struct()?;
                            Some(BudgetLimit {
                                kind: u(bf.first()?)?.try_into().ok()?,
                                asset_id: b32(bf.get(1)?)?,
                                limit: u(bf.get(2)?)?,
                            })
                        })
                        .collect::<Option<_>>()?,
                    not_before: u(f.get(8)?)?.try_into().ok()?,
                    expires_at: u(f.get(9)?)?.try_into().ok()?,
                    accept_mode: u(f.get(10)?)?.try_into().ok()?,
                })
            }
            code::CAPABILITY_REVOKE => Op::CapabilityRevoke(CapabilityRevoke {
                grant_id: b32(f.first()?)?,
                expected_version: u(f.get(1)?)?.try_into().ok()?,
                p2p_seq_cutoff: u(f.get(2)?)?.try_into().ok()?,
            }),
            code::RATING_SET => Op::RatingSet(RatingSet {
                matter: u(f.first()?)?.try_into().ok()?,
                target_kind: u(f.get(1)?)?.try_into().ok()?,
                target: b32(f.get(2)?)?,
                category: b32(f.get(3)?)?,
                category_name: s(f.get(4)?)?,
                value: f.get(5)?.as_int()?.try_into().ok()?,
                prior_version: u(f.get(6)?)?.try_into().ok()?,
            }),
            code::BALANCE_TRANSFER => Op::BalanceTransfer(BalanceTransfer {
                asset_id: b32(f.first()?)?,
                amount: u(f.get(1)?)?,
                recipient_kind: u(f.get(2)?)?.try_into().ok()?,
                recipient: b32(f.get(3)?)?,
                memo: b32(f.get(4)?)?,
            }),
            // CHAIN-SPEC 1.9: the body is the policy's three fields.
            code::POLICY_SET => Op::PolicySet(Policy::from_fields(f)?),
            code::RECOVERY_START => Op::RecoveryStart(Policy::from_fields(f)?),
            code::SHARED_CREATE => Op::SharedCreate(Policy::from_fields(f)?),
            code::POLICY_CANCEL => {
                Op::PolicyCancel(PolicyCancel { kind: u(f.first()?)?.try_into().ok()?, proposal_id: b32(f.get(1)?)? })
            }
            code::PROPOSAL_CREATE => Op::ProposalCreate(ProposalCreate {
                account: b32(f.first()?)?,
                expires_at: u(f.get(1)?)?.try_into().ok()?,
                op_type: u(f.get(2)?)?.try_into().ok()?,
                action: match Op::from_value(code::BALANCE_TRANSFER, f.get(3)?)? {
                    Op::BalanceTransfer(t) => t,
                    _ => return None,
                },
            }),
            code::PROPOSAL_APPROVE => Op::ProposalApprove(ProposalApprove {
                proposal_id: b32(f.first()?)?,
                approvals: f.get(1)?.as_list()?.iter().map(bytes).collect::<Option<_>>()?,
            }),
            code::PROPOSAL_EXECUTE => Op::ProposalExecute(ProposalExecute {
                proposal_id: b32(f.first()?)?,
                rep_reads: f
                    .get(1)?
                    .as_list()?
                    .iter()
                    .map(|x| {
                        let rf = x.as_struct()?;
                        Some(RepRead {
                            node: u(rf.first()?)?.try_into().ok()?,
                            approver: u(rf.get(1)?)?.try_into().ok()?,
                        })
                    })
                    .collect::<Option<_>>()?,
            }),
            code::PAYOUT_SET => Op::PayoutSet(PayoutSet {
                validator_key_id: b32(f.first()?)?,
                recipients: f
                    .get(1)?
                    .as_list()?
                    .iter()
                    .map(|x| {
                        let rf = x.as_struct()?;
                        Some(PayoutRecipient {
                            kind: u(rf.first()?)?.try_into().ok()?,
                            id: b32(rf.get(1)?)?,
                            bps: u(rf.get(2)?)?.try_into().ok()?,
                        })
                    })
                    .collect::<Option<_>>()?,
            }),
            code::PENDING_CLAIM => Op::PendingClaim(PendingClaim {
                pending_ids: f.first()?.as_list()?.iter().map(b32).collect::<Option<_>>()?,
            }),
            code::AWARD_DELIVERY_SET => {
                Op::AwardDeliverySet(AwardDeliverySet { mode: u(f.first()?)?.try_into().ok()? })
            }
            code::AWARD_CLAIM => {
                Op::AwardClaim(AwardClaim { amount: u(f.first()?)?, max_credits: u(f.get(1)?)?.try_into().ok()? })
            }
            // Fee sponsors (P61 "Fee sponsors: rule version 11").
            code::FEE_SPONSOR_SET => Op::FeeSponsorSet(Box::new(so::FeeSponsorSet::from_fields(f)?)),
            code::FEE_SPONSOR_REVOKE => Op::FeeSponsorRevoke(so::FeeSponsorRevoke::from_fields(f)?),
            code::IDENTITY_KEEP if f.is_empty() => Op::IdentityKeep,
            code::IDENTITY_LEAVE if f.is_empty() => Op::IdentityLeave,
            code::IDENTITY_JOIN => Op::IdentityJoin(IdentityJoin { wallet: f.first()?.as_bytes()?.try_into().ok()? }),
            code::IDENTITY_REMOVE => {
                Op::IdentityRemove(IdentityRemove { wallet: f.first()?.as_bytes()?.try_into().ok()? })
            }
            code::DELEGATION_SET => Op::DelegationSet(DelegationSet {
                collection: f.first()?.as_bytes()?.try_into().ok()?,
                delegate: f.get(1)?.as_bytes()?.try_into().ok()?,
                use_case: u(f.get(2)?)?.try_into().ok()?,
                all_tokens: u(f.get(3)?)?.try_into().ok()?,
                token_id: b32(f.get(4)?)?,
                expiry: u(f.get(5)?)?.try_into().ok()?,
            }),
            code::DELEGATION_REVOKE => Op::DelegationRevoke(DelegationRevoke::from_fields(f)?),
            // Rule version 7 (P61 1.15, 1.16).
            code::GROUP_CREATE => Op::GroupCreate(wo::GroupCreate::from_fields(f)?),
            code::GROUP_REPLACE => Op::GroupReplace(wo::GroupReplace::from_fields(f)?),
            code::ROLE_GRANT => Op::RoleGrant(wo::RoleGrant::from_fields(f)?),
            code::ROLE_REVOKE => Op::RoleRevoke(wo::RoleRevoke::from_fields(f)?),
            code::WAVE_CREATE => Op::WaveCreate(wo::WaveCreate::from_fields(f)?),
            code::WAVE_POLICY_REPLACE => Op::WavePolicyReplace(Box::new(wo::WavePolicyReplace::from_fields(f)?)),
            code::WAVE_CLOSE => Op::WaveClose(wo::WaveClose::from_fields(f)?),
            code::MODERATION_DECIDE => Op::ModerationDecide(wo::ModerationDecide::from_fields(f)?),
            code::WAVE_PAUSE_SET => Op::WavePauseSet(wo::WavePauseSet::from_fields(f)?),
            code::WAVE_PAUSE_REMOVE => Op::WavePauseRemove(wo::WavePauseRemove::from_fields(f)?),
            code::DECISION_OPEN => Op::DecisionOpen(wo::DecisionOpen::from_fields(f)?),
            code::SUBMISSION_CREATE => Op::SubmissionCreate(wo::SubmissionCreate::from_fields(f)?),
            code::SUBMISSION_WITHDRAW => Op::SubmissionWithdraw(wo::SubmissionWithdraw::from_fields(f)?),
            code::VOTE_SET => Op::VoteSet(wo::VoteSet::from_fields(f)?),
            code::POLL_CREATE => Op::PollCreate(wo::PollCreate::from_fields(f)?),
            code::POLL_BALLOT_SET => Op::PollBallotSet(wo::PollBallotSet::from_fields(f)?),
            code::SETTLEMENT_REQUEST => Op::SettlementRequest(wo::SettlementRequest::from_fields(f)?),
            code::VOTE_RELEASE => Op::VoteRelease(wo::VoteRelease::from_fields(f)?),
            code::DECISION_CREATE => Op::DecisionCreate(Box::new(wo::DecisionCreate::from_fields(f)?)),
            code::DECISION_ARCHIVE => Op::DecisionArchive(wo::DecisionArchive::from_fields(f)?),
            code::DECISION_EXPORT_SET => Op::DecisionExportSet(wo::DecisionExportSet::from_fields(f)?),
            code::SUBMISSION_EDIT => Op::SubmissionEdit(wo::SubmissionEdit::from_fields(f)?),
            // P61 "Curation" (proposed).
            code::CURATION_CREATE => Op::CurationCreate(cu::CurationCreate::from_fields(f)?),
            code::CURATION_REPLACE => Op::CurationReplace(cu::CurationReplace::from_fields(f)?),
            code::CURATION_CLOSE => Op::CurationClose(cu::CurationClose::from_fields(f)?),
            code::CURATION_ENTRY_SET => Op::CurationEntrySet(cu::CurationEntrySet::from_fields(f)?),
            code::CURATION_POST_SET => Op::CurationPostSet(cu::CurationPostSet::from_fields(f)?),
            // Rule version 12 (catalogue F.1).
            code::ASSET_CREATE => Op::AssetCreate(aso::AssetCreate::from_fields(f)?),
            code::ASSET_MINT => Op::AssetMint(aso::AssetMint::from_fields(f)?),
            code::ASSET_BURN => Op::AssetBurn(aso::AssetBurn::from_fields(f)?),
            // Rule version 19 (P61 "Pools").
            c if crate::devnet::row(c).is_some() => Op::Devnet(crate::devnet::Body::decode(c, v)?),
            code::POOL_CREATE => Op::PoolCreate(plo::PoolCreate::from_fields(f)?),
            code::POOL_ADD_LIQUIDITY => Op::PoolAddLiquidity(plo::PoolAddLiquidity::from_fields(f)?),
            code::POOL_REMOVE_LIQUIDITY => Op::PoolRemoveLiquidity(plo::PoolRemoveLiquidity::from_fields(f)?),
            code::POOL_SWAP => Op::PoolSwap(plo::PoolSwap::from_fields(f)?),
            // Rule version 12 (catalogue NF1).
            code::COLLECTION_CREATE => Op::CollectionCreate(no::CollectionCreate::from_fields(f)?),
            code::WORK_CREATE => Op::WorkCreate(Box::new(no::WorkCreate::from_fields(f)?)),
            #[cfg(feature = "test-clock")]
            code::CLASS_ADD if f.len() == 41 => Op::Devnet(crate::devnet::Body::decode(code::CLASS_ADD, v)?),
            code::CLASS_ADD => Op::ClassAdd(Box::new(no::ClassAdd::from_fields(f)?)),
            code::CREATOR_ACCEPT => Op::CreatorAccept(no::CreatorAccept::from_fields(f)?),
            code::NFT_MINT => Op::NftMint(no::NftMint::from_fields(f)?),
            code::NFT_TRANSFER => Op::NftTransfer(no::NftTransfer::from_fields(f)?),
            code::NFT_BURN => Op::NftBurn(no::NftBurn::from_fields(f)?),
            code::RECEIPT_ACCEPT => Op::ReceiptAccept(no::ReceiptAccept::from_fields(f)?),
            // Rule version 14 (catalogue NF2).
            code::ORDER_CREATE => Op::OrderCreate(Box::new(mo::OrderCreate::from_fields(f)?)),
            code::ORDER_CANCEL => Op::OrderCancel(mo::OrderCancel::from_fields(f)?),
            code::ORDER_FILL => Op::OrderFill(Box::new(mo::OrderFill::from_fields(f)?)),
            // Rule version 18 (`content`).
            code::POWER_RENOUNCE => Op::PowerRenounce(cto::PowerRenounce::from_fields(f)?),
            code::CONTENT_SET => Op::ContentSet(cto::ContentSet::from_fields(f)?),
            code::POWER_CANCEL => Op::PowerCancel(cto::PowerCancel::from_fields(f)?),
            code::CONTENT_ACCEPT => Op::ContentAccept(cto::ContentAccept::from_fields(f)?),
            // The pTDH row (P65 section 10).
            code::PTDH_GRANT => Op::PtdhGrant(Box::new(po::PtdhGrant::from_fields(f)?)),
            code::PTDH_REVOKE => Op::PtdhRevoke(po::PtdhRevoke::from_fields(f)?),
            code::PTDH_END_SET => Op::PtdhEndSet(po::PtdhEndSet::from_fields(f)?),
            code::PTDH_RATE => Op::PtdhRate(po::PtdhRate::from_fields(f)?),
            // Rule version 10 (`identity_extras`).
            code::HANDLE_RELEASE => Op::HandleRelease(ie::HandleRelease { expected_current: s(f.first()?)? }),
            code::IDENTITY_EXIT => Op::IdentityExit(ie::IdentityExit { from: b32(f.first()?)? }),
            code::DELEGATION_MANAGER_SET => Op::DelegationManagerSet(ie::DelegationManagerSet::from_fields(f)?),
            code::DELEGATION_MANAGER_REVOKE => Op::DelegationManagerRevoke(DelegationRevoke::from_fields(f)?),
            code::DELEGATION_RENOUNCE => Op::DelegationRenounce(DelegationRevoke::from_fields(f)?),
            // Profile statements (D192).
            code::PROFILE_STATEMENT_SET => Op::ProfileStatementSet(st::ProfileStatementSet::from_fields(f)?),
            code::PROFILE_STATEMENT_REMOVE => Op::ProfileStatementRemove(st::ProfileStatementRemove::from_fields(f)?),
            // Identity merges (P61, rule version 10).
            code::IDENTITY_MERGE => Op::IdentityMerge(mg::IdentityMerge::from_fields(f)?),
            code::IDENTITY_MERGE_STEP => Op::IdentityMergeStep(mg::IdentityMergeStep::from_fields(f)?),
            // The AI row (P61 1.17).
            code::PROVIDER_REGISTER => Op::ProviderRegister(ao::ProviderRegister::from_fields(f)?),
            code::PROVIDER_UPDATE => Op::ProviderUpdate(ao::ProviderUpdate::from_fields(f)?),
            // A variant body: its case, then the case's fields.
            code::SERVING_GRANT => Op::ServingGrant(ao::ServingGrant::from_fields(f)?),
            // The model list (6529 AI's part A).
            code::MODEL_REGISTER => Op::ModelRegister(Box::new(am::ModelRegister::from_fields(f)?)),
            code::MODEL_WITHDRAW => Op::ModelWithdraw(am::ModelWithdraw::from_fields(f)?),
            // 6529 AI's paid channels (rule version 15).
            code::CHANNEL_OPEN => Op::ChannelOpen(ac::ChannelOpen::from_fields(f)?),
            code::CHANNEL_CLAIM => Op::ChannelClaim(ac::ChannelClaim::from_fields(f)?),
            code::CHANNEL_CLOSE_COOP => Op::ChannelCloseCoop(ac::ChannelCloseCoop::from_fields(f)?),
            // Founder-run champions (rule version 17).
            code::CHAMPION_CREATE => Op::ChampionCreate(ch::ChampionCreate::from_fields(f)?),
            code::STORE_ROOT_SET => Op::StoreRootSet(ch::StoreRootSet::from_fields(f)?),
            code::CHAMPION_UPDATE => Op::ChampionUpdate(ch::ChampionUpdate::from_fields(f)?),
            // Champion key creation (rule version 18).
            code::CHAMPION_LIST => Op::ChampionList(Box::new(ck::ChampionList::from_fields(f)?)),
            code::CHAMPION_RELEASE => Op::ChampionRelease(ck::ChampionRelease::from_fields(f)?),
            // Messaging devices (rule version 18).
            code::MLS_DEVICE_SET => Op::MlsDeviceSet(md::MlsDeviceSet::from_fields(f)?),
            code::MLS_DEVICE_REMOVE => Op::MlsDeviceRemove(md::MlsDeviceRemove::from_fields(f)?),
            // Contract wallets' approvals (rule version 18).
            code::APPROVAL_PROVE => Op::ApprovalProve(apv::ApprovalProve::from_fields(f)?),
            // A contract wallet's delegate (rule version 19).
            wd::WALLET_DELEGATE_SET => Op::WalletDelegateSet(wd::WalletDelegateSet::from_fields(f)?),
            wd::WALLET_DELEGATE_RENOUNCE => Op::WalletDelegateRenounce(wd::WalletDelegateRenounce::from_fields(f)?),
            // Escrow (P61 "Escrow: rule version 11").
            code::ESCROW_CREATE => Op::EscrowCreate(Box::new(eo::EscrowCreate::from_fields(f)?)),
            code::ESCROW_FUND => Op::EscrowFund(eo::EscrowFund::from_fields(f)?),
            code::ESCROW_RELEASE => Op::EscrowRelease(eo::EscrowRelease::from_fields(f)?),
            code::ESCROW_REFUND => Op::EscrowRefund(eo::EscrowRefund::from_fields(f)?),
            code::ESCROW_CANCEL => Op::EscrowCancel(eo::EscrowCancel::from_fields(f)?),
            // Rule version 13 (P61 "Reading Ethereum by proof").
            code::EXTERNAL_CHECKPOINT_SUBMIT => {
                Op::ExternalCheckpointSubmit(etho::ExternalCheckpointSubmit::from_fields(f)?)
            }
            code::EXTERNAL_INPUT_SUBMIT => Op::ExternalInputSubmit(etho::ExternalInputSubmit::from_fields(f)?),
            // Rule version 18 (P61 1.26, "Bridge").
            code::BRIDGE_LOCK => Op::BridgeLock(bo::BridgeLock::from_fields(f)?),
            code::BRIDGE_BURN => Op::BridgeBurn(bo::BridgeBurn::from_fields(f)?),
            code::BRIDGE_REFUND => Op::BridgeRefund(bo::BridgeRefund::from_fields(f)?),
            // Rule version 18 (P61 1.31, "Decision export and delivery jobs").
            code::DECISION_EXPORT => Op::DecisionExport(dlo::DecisionExport::from_fields(f)?),
            code::DELIVERY_JOB_FUND => Op::DeliveryJobFund(dlo::DeliveryJobFund::from_fields(f)?),
            code::DELIVERY_FEE_CLAIM => Op::DeliveryFeeClaim(dlo::DeliveryFeeClaim::from_fields(f)?),
            code::DELIVERY_JOB_SETTLE => Op::DeliveryJobSettle(dlo::DeliveryJobSettle::from_fields(f)?),
            code::PAYMENT_HOLD => Op::PaymentHold(crate::holds::PaymentHold::from_fields(f)?),
            code::BATCH_TRANSFER => Op::BatchTransfer(crate::batch::BatchTransfer::from_fields(f)?),
            code::MIXED_REQUEST => Op::MixedRequest(crate::mixed::MixedRequest::from_fields(f)?),
            // P61 "Private groups".
            code::PRIVATE_GROUP_CREATE => Op::PrivateGroupCreate(pg::PrivateGroupCreate::from_fields(f)?),
            code::KEY_EPOCH_COMMIT => Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit::from_fields(f)?)),
            code::KEY_EPOCH_PROPOSAL => Op::KeyEpochProposal(pg::KeyEpochProposal::from_fields(f)?),
            code::KEY_EPOCH_REPAIR => Op::KeyEpochRepair(pg::KeyEpochRepair::from_fields(f)?),
            code::PRIVATE_GROUP_RESTART => Op::PrivateGroupRestart(pg::PrivateGroupRestart::from_fields(f)?),
            code::PRIVATE_GROUP_PAYER_SET => Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet::from_fields(f)?),
            _ => return None,
        })
    }

    /// The body as a schema value, for encoding and hashing.
    pub fn to_value(&self) -> Value {
        let uv = |x: u128| Value::Uint(x);
        let bv = Value::b32;
        Value::Struct(match self {
            Op::IdentityCreate(o) => vec![
                Value::Bytes(o.legacy_id.to_vec()),
                Value::Str(o.handle.clone()),
                Value::Bytes(o.profile_doc_cid.clone()),
            ],
            Op::ProfileReplace(o) => vec![uv(o.expected_version.into()), Value::Bytes(o.doc_cid.clone())],
            Op::HandleClaim(o) => vec![Value::Str(o.handle.clone()), Value::Str(o.expected_current.clone())],
            Op::AccountControlChange(o) => vec![
                Value::Bytes(o.expected_anchor.to_vec()),
                Value::Bytes(o.new_anchor.to_vec()),
                uv(o.expected_funds_policy.into()),
                uv(o.new_funds_policy.into()),
            ],
            Op::CapabilityAccept(o) => {
                vec![bv(&o.grant_id), uv(o.expected_version.into()), Value::Bool(o.accept)]
            }
            Op::NonceSkip(o) => vec![bv(&o.key_id), uv(o.lane.into()), uv(o.new_next.into())],
            Op::CapabilityGrant(o) => vec![
                uv(o.grantee_kind.into()),
                bv(&o.grantee),
                uv(o.grantee_key_type.into()),
                Value::Bytes(o.grantee_public_key.clone()),
                Value::List(o.ops.iter().map(|&x| uv(x.into())).collect()),
                uv(o.flags.into()),
                Value::List(
                    o.scopes
                        .iter()
                        .map(|sc| Value::Struct(vec![uv(sc.object_kind.into()), bv(&sc.object_id)]))
                        .collect(),
                ),
                Value::List(
                    o.budgets
                        .iter()
                        .map(|b| Value::Struct(vec![uv(b.kind.into()), bv(&b.asset_id), uv(b.limit)]))
                        .collect(),
                ),
                uv(o.not_before.into()),
                uv(o.expires_at.into()),
                uv(o.accept_mode.into()),
            ],
            Op::CapabilityRevoke(o) => {
                vec![bv(&o.grant_id), uv(o.expected_version.into()), uv(o.p2p_seq_cutoff.into())]
            }
            Op::RatingSet(o) => vec![
                uv(o.matter.into()),
                uv(o.target_kind.into()),
                bv(&o.target),
                bv(&o.category),
                Value::Str(o.category_name.clone()),
                Value::Int(o.value.into()),
                uv(o.prior_version.into()),
            ],
            Op::BalanceTransfer(o) => {
                vec![bv(&o.asset_id), uv(o.amount), uv(o.recipient_kind.into()), bv(&o.recipient), bv(&o.memo)]
            }
            Op::PolicySet(p) | Op::RecoveryStart(p) | Op::SharedCreate(p) => p.fields(),
            Op::PolicyCancel(o) => vec![uv(o.kind.into()), bv(&o.proposal_id)],
            Op::PolicySet2(p) => p.fields(),
            Op::RecoveryStart2(r) => r.fields(),
            Op::WalletLock(l) => vec![uv(l.action.into())],
            Op::ValidatorSeatSet(o) => vec![bv(&o.account)],
            Op::ProposalCreate(o) => vec![
                bv(&o.account),
                uv(o.expires_at.into()),
                uv(o.op_type.into()),
                Op::BalanceTransfer(o.action.clone()).to_value(),
            ],
            Op::ProposalApprove(o) => {
                vec![bv(&o.proposal_id), Value::List(o.approvals.iter().map(|a| Value::Bytes(a.clone())).collect())]
            }
            Op::NetworkCreate(o) => o.fields(),
            Op::ProposalApprove2(o) => o.fields(),
            Op::ProposalExecute2(id) => vec![Value::b32(id)],
            Op::ProposalCreate2(o) => o.fields(),
            Op::ProposalApprove3(o) => o.fields(),
            Op::ProposalExecute3(o) => o.fields(),
            Op::ProposalExecute(o) => vec![
                bv(&o.proposal_id),
                Value::List(
                    o.rep_reads.iter().map(|r| Value::Struct(vec![uv(r.node.into()), uv(r.approver.into())])).collect(),
                ),
            ],
            Op::PayoutSet(o) => vec![
                bv(&o.validator_key_id),
                Value::List(
                    o.recipients
                        .iter()
                        .map(|r| Value::Struct(vec![uv(r.kind.into()), bv(&r.id), uv(r.bps.into())]))
                        .collect(),
                ),
            ],
            Op::PendingClaim(o) => vec![Value::List(o.pending_ids.iter().map(bv).collect())],
            Op::AwardDeliverySet(o) => vec![uv(o.mode.into())],
            Op::AwardClaim(o) => vec![uv(o.amount), uv(o.max_credits.into())],
            Op::FeeSponsorSet(o) => o.to_fields(),
            Op::FeeSponsorRevoke(o) => o.to_fields(),
            Op::IdentityKeep | Op::IdentityLeave => vec![],
            Op::IdentityJoin(IdentityJoin { wallet }) | Op::IdentityRemove(IdentityRemove { wallet }) => {
                vec![Value::Bytes(wallet.to_vec())]
            }
            Op::DelegationSet(o) => vec![
                Value::Bytes(o.collection.to_vec()),
                Value::Bytes(o.delegate.to_vec()),
                uv(o.use_case.into()),
                uv(o.all_tokens.into()),
                bv(&o.token_id),
                uv(o.expiry.into()),
            ],
            Op::DelegationRevoke(o) | Op::DelegationManagerRevoke(o) | Op::DelegationRenounce(o) => vec![
                uv(o.scope.into()),
                bv(&o.holder),
                Value::Bytes(o.collection.to_vec()),
                Value::Bytes(o.delegate.to_vec()),
                uv(o.use_case.into()),
                uv(o.all_tokens.into()),
                bv(&o.token_id),
            ],
            Op::GroupCreate(o) => o.to_fields(),
            Op::GroupReplace(o) => o.to_fields(),
            Op::RoleGrant(o) => o.to_fields(),
            Op::RoleRevoke(o) => o.to_fields(),
            Op::WaveCreate(o) => o.to_fields(),
            Op::WavePolicyReplace(o) => o.to_fields(),
            Op::WaveClose(o) => o.to_fields(),
            Op::ModerationDecide(o) => o.to_fields(),
            Op::WavePauseSet(o) => o.to_fields(),
            Op::WavePauseRemove(o) => o.to_fields(),
            Op::DecisionOpen(o) => o.to_fields(),
            Op::SubmissionCreate(o) => o.to_fields(),
            Op::SubmissionWithdraw(o) => o.to_fields(),
            Op::VoteSet(o) => o.to_fields(),
            Op::PollCreate(o) => o.to_fields(),
            Op::PollBallotSet(o) => o.to_fields(),
            Op::SettlementRequest(o) => o.to_fields(),
            Op::VoteRelease(o) => o.to_fields(),
            Op::DecisionCreate(o) => o.to_fields(),
            Op::DecisionArchive(o) => o.to_fields(),
            Op::DecisionExportSet(o) => o.to_fields(),
            Op::SubmissionEdit(o) => o.to_fields(),
            Op::CurationCreate(o) => o.to_fields(),
            Op::CurationReplace(o) => o.to_fields(),
            Op::CurationClose(o) => o.to_fields(),
            Op::CurationEntrySet(o) => o.to_fields(),
            Op::CurationPostSet(o) => o.to_fields(),
            Op::AssetCreate(o) => o.to_fields(),
            Op::AssetMint(o) => o.to_fields(),
            Op::AssetBurn(o) => o.to_fields(),
            Op::Devnet(body) => body.fields().to_vec(),
            Op::PoolCreate(o) => o.to_fields(),
            Op::PoolAddLiquidity(o) => o.to_fields(),
            Op::PoolRemoveLiquidity(o) => o.to_fields(),
            Op::PoolSwap(o) => o.to_fields(),
            Op::CollectionCreate(o) => o.to_fields(),
            Op::WorkCreate(o) => o.to_fields(),
            Op::ClassAdd(o) => o.to_fields(),
            Op::CreatorAccept(o) => o.to_fields(),
            Op::NftMint(o) => o.to_fields(),
            Op::NftTransfer(o) => o.to_fields(),
            Op::NftBurn(o) => o.to_fields(),
            Op::ReceiptAccept(o) => o.to_fields(),
            Op::OrderCreate(o) => o.to_fields(),
            Op::OrderCancel(o) => o.to_fields(),
            Op::OrderFill(o) => o.to_fields(),
            Op::OrderFill2(o, min) => {
                let mut fields = o.to_fields();
                fields.push(uv(*min));
                fields
            }
            Op::PowerRenounce(o) => o.to_fields(),
            Op::ContentSet(o) => o.to_fields(),
            Op::PowerCancel(o) => o.to_fields(),
            Op::ContentAccept(o) => o.to_fields(),
            Op::PtdhGrant(o) => o.to_fields(),
            Op::PtdhRevoke(o) => o.to_fields(),
            Op::PtdhEndSet(o) => o.to_fields(),
            Op::PtdhRate(o) => o.to_fields(),
            Op::HandleRelease(o) => vec![Value::Str(o.expected_current.clone())],
            Op::IdentityExit(o) => vec![bv(&o.from)],
            Op::DelegationManagerSet(o) => o.to_fields(),
            Op::ProfileStatementSet(o) => o.to_fields(),
            Op::ProfileStatementRemove(o) => o.to_fields(),
            Op::IdentityMerge(o) => o.to_fields(),
            Op::IdentityMergeStep(o) => o.to_fields(),
            Op::ProviderRegister(o) => o.to_fields(),
            Op::ProviderUpdate(o) => o.to_fields(),
            Op::ServingGrant(o) => o.to_fields(),
            Op::ModelRegister(o) => o.to_fields(),
            Op::ModelWithdraw(o) => o.to_fields(),
            Op::ChannelOpen(o) => o.to_fields(),
            Op::ChannelClaim(o) => o.to_fields(),
            Op::ChannelCloseCoop(o) => o.to_fields(),
            Op::ChampionCreate(o) => o.to_fields(),
            Op::StoreRootSet(o) => o.to_fields(),
            Op::ChampionUpdate(o) => o.to_fields(),
            Op::ChampionList(o) => o.to_fields(),
            Op::ChampionRelease(o) => o.to_fields(),
            Op::MlsDeviceSet(o) => o.to_fields(),
            Op::MlsDeviceRemove(o) => o.to_fields(),
            Op::ApprovalProve(o) => o.to_fields(),
            Op::WalletDelegateSet(o) => o.to_fields(),
            Op::WalletDelegateRenounce(o) => o.to_fields(),
            Op::EscrowCreate(o) => o.to_fields(),
            Op::EscrowFund(o) => o.to_fields(),
            Op::EscrowRelease(o) => o.to_fields(),
            Op::EscrowRefund(o) => o.to_fields(),
            Op::EscrowCancel(o) => o.to_fields(),
            Op::ExternalCheckpointSubmit(o) => o.to_fields(),
            Op::ExternalInputSubmit(o) => o.to_fields(),
            Op::BridgeLock(o) => o.to_fields(),
            Op::BridgeBurn(o) => o.to_fields(),
            Op::BridgeRefund(o) => o.to_fields(),
            Op::DecisionExport(o) => o.to_fields(),
            Op::DeliveryJobFund(o) => o.to_fields(),
            Op::DeliveryFeeClaim(o) => o.to_fields(),
            Op::DeliveryJobSettle(o) => o.to_fields(),
            Op::PaymentHold(o) => o.fields(),
            Op::BatchTransfer(o) => o.to_fields(),
            Op::MixedRequest(o) => o.fields().unwrap_or_default(),
            Op::PrivateGroupCreate(o) => o.to_fields(),
            Op::KeyEpochCommit(o) => o.to_fields(),
            Op::KeyEpochProposal(o) => o.to_fields(),
            Op::KeyEpochRepair(o) => o.to_fields(),
            Op::PrivateGroupRestart(o) => o.to_fields(),
            Op::PrivateGroupPayerSet(o) => o.to_fields(),
        })
    }

    /// The schema rules of the body, in field order: CHAIN-SPEC §1.5 step 5
    /// for CAPABILITY_GRANT's grant rules, step 6 for every other body.
    /// `h` is the transaction's header. Identifiers are non-zero unless
    /// optional (P40 §2.5), the zero address word included.
    pub fn check(&self, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
        // Rule version 9's wallet rules (proposed): their bodies, and
        // principal zero's place for POLICY_SET and RECOVERY_START.
        crate::wallet_rules::check_op(self, h, rules)?;
        match self {
            Op::PolicySet2(_) | Op::RecoveryStart2(_) | Op::WalletLock(_) => Ok(()),
            Op::ValidatorSeatSet(o) => crate::validator_seat::check(o),
            Op::IdentityCreate(o) => check_identity_create(o, rules),
            Op::ProfileReplace(o) => {
                cid_or_empty(&o.doc_cid, 2)?;
                if o.doc_cid.is_empty() && o.expected_version == 0 {
                    return Err(Reject::field(codes::FIELD_RULE, 2, 0));
                }
                Ok(())
            }
            Op::HandleClaim(o) => {
                if !text::is_handle_at(&o.handle, rules) {
                    return Err(Reject::field(codes::BAD_TEXT, 1, 0));
                }
                if !o.expected_current.is_empty() && !text::is_handle_at(&o.expected_current, rules) {
                    return Err(Reject::field(codes::BAD_TEXT, 2, 0));
                }
                if o.expected_current == o.handle {
                    return Err(Reject::field(codes::FIELD_RULE, 2, 0));
                }
                Ok(())
            }
            Op::NonceSkip(o) => {
                // keyId zero names a shared account's namespace (account, 0,
                // lane), one a lane whoever signs: step 6 allows it, as one
                // of 1.6's identifiers whose rule allows zero (CHAIN-SPEC
                // 1.6, 1.7), and the handler, which knows the principal,
                // refuses it for an identity.
                // A key signing through a grant skips only its own namespaces.
                if h.auth_ref != ZERO32 && o.key_id != h.key_id {
                    return Err(Reject::field(codes::NAMESPACE_NOT_OWN, 1, 0));
                }
                if o.lane > 15 {
                    return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
                }
                Ok(())
            }
            Op::CapabilityGrant(o) => check_grant(o, h, rules),
            Op::AccountControlChange(o) => {
                let policy = |p| matches!(p, FUNDS_ANY_BOUND | FUNDS_ANCHOR_ONLY);
                if !policy(o.expected_funds_policy) {
                    return Err(Reject::field(codes::BAD_ENUM, 3, 0));
                }
                if !policy(o.new_funds_policy) {
                    return Err(Reject::field(codes::BAD_ENUM, 4, 0));
                }
                if (o.new_anchor, o.new_funds_policy) == (o.expected_anchor, o.expected_funds_policy) {
                    return Err(Reject::field(codes::FIELD_RULE, 4, 0));
                }
                Ok(())
            }
            Op::CapabilityAccept(o) => {
                if o.grant_id == ZERO32 {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 0));
                }
                if o.expected_version == 0 {
                    return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
                }
                Ok(())
            }
            Op::CapabilityRevoke(o) => {
                if o.grant_id == ZERO32 {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 0));
                }
                if o.expected_version == 0 {
                    return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
                }
                // A cutoff applies to DISCUSS grants (P40 §6.8). Where the
                // rule set grants no DISCUSS, as rule version 1, a non-zero
                // one is refused, naming field 3 (CHAIN-SPEC 5.5).
                if o.p2p_seq_cutoff != 0 && !rules.grant_ops.contains(&code::DISCUSS) {
                    return Err(Reject::field(codes::FIELD_RULE, 3, 0));
                }
                Ok(())
            }
            Op::RatingSet(o) => check_rating(o, h, rules),
            // P40 §10.1's field order (CHAIN-SPEC 1.3): the asset (the
            // currencyAsset in force, 0x0909, or from rule version 12 a
            // created asset at principal zero, `asset_ops`), the amount,
            // the recipient's kind, the recipient, the memo.
            Op::BalanceTransfer(o) => {
                aso::check_transfer_asset(&o.asset_id, h, rules)?;
                if o.amount == 0 || o.amount > rules.max_amount {
                    return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
                }
                // Rule version 1's: an address alone. PRINCIPAL is defined
                // but not enabled, since no principal exists.
                if !rules.transfer_recipient_kinds.contains(&o.recipient_kind) {
                    return Err(Reject::field(codes::BAD_ENUM, 3, 0));
                }
                // Rule version 12: a created asset goes to an address alone.
                aso::check_transfer_recipient_kind(&o.asset_id, o.recipient_kind, rules)?;
                match o.recipient_kind {
                    RECIPIENT_PRINCIPAL => {
                        if o.recipient == ZERO32 {
                            return Err(Reject::field(codes::FIELD_RULE, 4, 0));
                        }
                    }
                    RECIPIENT_ADDRESS => {
                        if word_address(&o.recipient).is_none() || o.recipient == ZERO32 {
                            return Err(Reject::field(codes::FIELD_RULE, 4, 0));
                        }
                    }
                    _ => return Err(Reject::field(codes::BAD_ENUM, 3, 0)),
                }
                // Rule version 1's transfer carries no memo.
                if !rules.transfer_memo && o.memo != ZERO32 {
                    return Err(Reject::field(codes::FIELD_RULE, 5, 0));
                }
                Ok(())
            }
            // CHAIN-SPEC 1.9's policy limits, 0x010D on the policy.
            Op::PolicySet(p) | Op::RecoveryStart(p) | Op::SharedCreate(p) => {
                // The check names the policy as a whole: detail 0 (CHAIN-SPEC
                // 1.9's limits).
                p.check(rules).map_err(|_| Reject::new(codes::FIELD_RULE))
            }
            Op::PolicyCancel(o) => {
                // Kind 4, a pending control change, only where the rule set
                // runs the identity control rule.
                let control = o.kind == CANCEL_CONTROL && rules.control_rule();
                if !matches!(o.kind, CANCEL_WEAKENING | CANCEL_RECOVERY | CANCEL_PROPOSAL) && !control {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 0));
                }
                // Kind 4 cancels an identity's pending control change, so it
                // needs a principal: at principal zero, a wallet's own address
                // account, step 6 refuses it, 0x010D naming field 1, from the
                // header and body alone, free, under every rule set that
                // accepts kind 4 (P61 1.40, "The definition", and 5.5's step 6
                // table). At every rule version: before
                // the control rule no kind 4 passes this step, and since it no
                // block holds one at principal zero, as every node that ran
                // one would stop.
                if o.kind == CANCEL_CONTROL && h.principal == ZERO32 {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 0));
                }
                // A proposal's or a change's id for kinds 3 and 4, and zero
                // for the others. The reference names field 1 for this
                // fault too, the kind that decides it.
                let names_one = matches!(o.kind, CANCEL_PROPOSAL | CANCEL_CONTROL);
                if names_one != (o.proposal_id != ZERO32) {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 0));
                }
                Ok(())
            }
            // CHAIN-SPEC 1.12's step-6 rules, 0x010D: the account or proposal
            // id non-zero, since a bytes32 identifier in a body is non-zero
            // unless its rule allows zero (1.6), and these rules don't; the
            // rest reads state and is the handler's.
            Op::ProposalCreate(o) => {
                non_zero(&o.account, 1)?;
                if o.op_type != code::BALANCE_TRANSFER {
                    return Err(Reject::field(codes::FIELD_RULE, 3, 0));
                }
                // The action passes BALANCE_TRANSFER's rules, every fault
                // 0x010D on field 4, as the reference gives it.
                Op::BalanceTransfer(o.action.clone())
                    .check(h, rules)
                    .map_err(|_| Reject::field(codes::FIELD_RULE, 4, 0))
            }
            Op::ProposalApprove(o) => {
                non_zero(&o.proposal_id, 1)?;
                if o.approvals.is_empty() {
                    return Err(Reject::field(codes::FIELD_RULE, 2, 0));
                }
                // The proposals row holds a batch to what fits `maxTxWork`
                // at its prices (`proposals::max_approvals`: 43 under the
                // wallet rules, 44 without); rule set L takes the CE
                // maximum.
                if rules.proposals() && o.approvals.len() > crate::proposals::max_approvals(rules) {
                    return Err(Reject::field(codes::FIELD_RULE, 2, 0));
                }
                // Each exactly 65 bytes, `r || s || v`.
                if let Some(j) = o.approvals.iter().position(|a| a.len() != APPROVAL_BYTES) {
                    return Err(Reject::field(codes::FIELD_RULE, 2, j as u32 + 1));
                }
                Ok(())
            }
            // Rule version 15's forms (proposed, `proposal_actions`).
            Op::NetworkCreate(o) => o.check(rules),
            Op::ProposalApprove2(o) => o.check(),
            Op::ProposalExecute2(id) => {
                if *id == ZERO32 {
                    Err(Reject::field(codes::FIELD_RULE, 1, 0))
                } else {
                    Ok(())
                }
            }
            Op::ProposalCreate2(o) => o.check(h, rules),
            Op::ProposalApprove3(o) => o.check(h, rules),
            Op::ProposalExecute3(o) => o.check(),
            Op::ProposalExecute(o) => {
                non_zero(&o.proposal_id, 1)?;
                // At most `maxRepReads` reads, the value in force (CHAIN-SPEC
                // 1.12, step 6); CE's maximum, 256, is the highest 3.2
                // allows.
                if o.rep_reads.len() > rules.max_rep_reads as usize {
                    return Err(Reject::field(codes::FIELD_RULE, 2, 0));
                }
                Ok(())
            }
            Op::PayoutSet(o) => check_payout(o, rules),
            Op::PendingClaim(o) => {
                // 1 to 16 ids; the CE maximum takes care of 16. Empty is
                // 0x010D, as CHAIN-SPEC's reference gives it.
                if o.pending_ids.is_empty() {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 0));
                }
                // Each id non-zero (CHAIN-SPEC 1.6). The set is ascending,
                // so a zero id is the first.
                if o.pending_ids[0] == ZERO32 {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 1));
                }
                Ok(())
            }
            // CHAIN-SPEC 1.13: `mode` AUTO or CLAIM, 0x010A naming field 1.
            Op::AwardDeliverySet(o) => {
                if !matches!(o.mode, MODE_AUTO | MODE_CLAIM) {
                    return Err(Reject::field(codes::BAD_ENUM, 1, 0));
                }
                Ok(())
            }
            // None: 1.13 checks the claim's fields at step 9.
            Op::AwardClaim(_) => Ok(()),
            // Fee sponsors (P61 "Fee sponsors: rule version 11"): `sponsor`.
            Op::FeeSponsorSet(o) => so::check_set(o, h, rules),
            Op::FeeSponsorRevoke(o) => so::check_revoke(o),
            // An empty body has no step-6 rule. Step 5 holds them to one
            // wallet and a principal (CHAIN-SPEC 1.3, 5.7); whether the
            // identity is HELD, and the wallet senior, is step 9's.
            Op::IdentityKeep | Op::IdentityLeave => Ok(()),
            // CHAIN-SPEC 1.14: `wallet` non-zero, 0x010D naming field 1.
            Op::IdentityJoin(IdentityJoin { wallet }) | Op::IdentityRemove(IdentityRemove { wallet }) => {
                if *wallet == [0; 20] {
                    return Err(Reject::field(codes::FIELD_RULE, 1, 0));
                }
                Ok(())
            }
            Op::DelegationSet(o) => check_delegation_set(o),
            Op::DelegationRevoke(o) => check_delegation_revoke(o, h),
            // Rule version 7: 1.15's in `wave_ops`, 1.16's in
            // `decision_ops`.
            Op::GroupCreate(o) => wo::check_group_create(o, rules),
            Op::GroupReplace(o) => wo::check_group_replace(o, rules),
            Op::RoleGrant(o) => wo::check_role_grant(o),
            Op::RoleRevoke(o) => wo::check_role_revoke(o),
            Op::WaveCreate(o) => wo::check_wave_create(o),
            Op::WavePolicyReplace(o) => wo::check_wave_policy_replace(o, h, rules),
            Op::WaveClose(o) => wo::check_wave_close(o),
            Op::ModerationDecide(o) => wo::check_moderation_decide(o),
            Op::WavePauseSet(o) => dops::check_wave_pause_set(o),
            Op::WavePauseRemove(o) => dops::check_wave_pause_remove(o),
            Op::DecisionOpen(o) => dops::check_decision_open(o),
            Op::SubmissionCreate(o) => dops::check_submission_create(o),
            Op::SubmissionWithdraw(o) => dops::check_submission_withdraw(o),
            Op::VoteSet(o) => dops::check_vote_set(o, rules),
            Op::PollCreate(o) => dops::check_poll_create(o, h),
            Op::PollBallotSet(o) => dops::check_poll_ballot_set(o),
            Op::SettlementRequest(o) => dops::check_settlement_request(o, rules),
            Op::VoteRelease(o) => dops::check_vote_release(o),
            Op::DecisionCreate(o) => dops::check_decision_create(o, h, rules),
            Op::DecisionArchive(o) => dops::check_decision_archive(o),
            Op::DecisionExportSet(o) => dops::check_decision_export_set(o),
            Op::SubmissionEdit(o) => dops::check_submission_edit(o),
            // P61 "Curation" (proposed): `curation`.
            Op::CurationCreate(o) => cu::check_create(o),
            Op::CurationReplace(o) => cu::check_replace(o),
            Op::CurationClose(o) => cu::check_close(o),
            Op::CurationEntrySet(o) => cu::check_entry_set(o),
            Op::CurationPostSet(o) => cu::check_post_set(o),
            // Rule version 12 (catalogue F.1): `asset_ops`.
            Op::AssetCreate(o) => aso::check_create(o, rules),
            Op::AssetMint(o) => aso::check_mint(o, rules),
            Op::AssetBurn(o) => aso::check_burn(o, rules),
            // Rule version 19 (P61 "Pools"): `pool_ops`.
            Op::Devnet(body) => body.check(h, rules),
            Op::PoolCreate(o) => plo::check_create(o, rules),
            Op::PoolAddLiquidity(o) => plo::check_add(o, rules),
            Op::PoolRemoveLiquidity(o) => plo::check_remove(o, rules),
            Op::PoolSwap(o) => plo::check_swap(o, rules),
            // Rule version 12 (catalogue NF1): `nft_ops`.
            Op::CollectionCreate(o) => no::check_collection_create(o, rules),
            Op::WorkCreate(o) => no::check_work_create(o, rules),
            Op::ClassAdd(o) => no::check_class_add(o, rules),
            Op::CreatorAccept(o) => no::check_creator_accept(o),
            Op::NftMint(o) => no::check_mint(o, rules),
            Op::NftTransfer(o) => no::check_transfer(o, rules),
            Op::NftBurn(o) => no::check_burn(o),
            Op::ReceiptAccept(o) => no::check_receipt_accept(o, rules),
            // Rule version 14 (catalogue NF2): `market_ops`.
            Op::OrderCreate(o) => mo::check_create(o, rules),
            Op::OrderCancel(o) => mo::check_cancel(o, rules),
            Op::OrderFill(o) => mo::check_fill(o, rules),
            Op::OrderFill2(o, min) => mo::check_fill2(o, *min, rules),
            // Rule version 18: `content_ops`.
            Op::PowerRenounce(o) => cto::check_power_renounce(o, rules),
            Op::ContentSet(o) => cto::check_content_set(o, rules),
            Op::PowerCancel(o) => cto::check_power_cancel(o, rules),
            Op::ContentAccept(o) => cto::check_content_accept(o),
            // The pTDH row (P65 section 10): `ptdh_ops`.
            Op::PtdhGrant(o) => po::check_grant(o, rules),
            Op::PtdhRevoke(o) => po::check_revoke(o, rules),
            Op::PtdhEndSet(o) => po::check_end_set(o),
            Op::PtdhRate(o) => po::check_rate(o, rules),
            // Rule version 10: `identity_extras`.
            Op::HandleRelease(o) => ie::check_handle_release_at(o, rules),
            Op::IdentityExit(o) => ie::check_identity_exit(o),
            Op::DelegationManagerSet(o) => ie::check_manager_set(o),
            Op::DelegationManagerRevoke(o) => ie::check_manager_revoke(o),
            Op::DelegationRenounce(o) => ie::check_renounce(o, h),
            // Profile statements (D192): `statements`, SET's check 2.1
            // reading the header.
            Op::ProfileStatementSet(o) => st::check_set(o, h),
            Op::ProfileStatementRemove(o) => st::check_remove(o),
            // Identity merges (P61, rule version 10): `merges`, IDENTITY_MERGE's
            // field 1 reading the header's principal.
            Op::IdentityMerge(o) => mg::check_merge(o, h),
            Op::IdentityMergeStep(o) => mg::check_step(o),
            // The AI row (P61 1.17): `ai_ops`, the body alone but for
            // SERVING_GRANT's own form, which reads the header's keyId.
            Op::ProviderRegister(o) => ao::check_register(o),
            Op::ProviderUpdate(o) => ao::check_update(o),
            Op::ServingGrant(o) => ao::check_grant(o, h),
            // The model list (6529 AI's part A): `ai_models`, the body alone.
            // An earlier header binds only the original, empty audit field.
            Op::ModelRegister(o) if !o.audit_ref.is_empty() && h.rule_version == rules.version => {
                am::check_panel_register(o, rules)
            }
            Op::ModelRegister(o) => am::check_register(o),
            Op::ModelWithdraw(o) => am::check_withdraw(o),
            // 6529 AI's paid channels (rule version 15): `ai_channels`,
            // CHANNEL_OPEN's field 1 reading the header's keyId and field 2
            // the deposit keys in force.
            Op::ChannelOpen(o) => ac::check_open(o, h, rules),
            Op::ChannelClaim(o) => ac::check_claim(o),
            Op::ChannelCloseCoop(o) => ac::check_close(o),
            // Founder-run champions (rule version 17): `champions`,
            // CHAMPION_CREATE's field 1 reading the header's principal.
            Op::ChampionCreate(o) => ch::check_create(o, h),
            Op::StoreRootSet(o) => ch::check_store(o),
            Op::ChampionUpdate(o) => ch::check_update(o),
            // Champion key creation (rule version 18): `champion_keys`.
            Op::ChampionList(o) => ck::check_list(o),
            Op::ChampionRelease(o) => ck::check_release(o),
            // Messaging devices (rule version 18): `mls_devices`.
            Op::MlsDeviceSet(o) => md::check_set(o, h),
            Op::MlsDeviceRemove(o) => md::check_remove(o, h),
            // Contract wallets' approvals (rule version 18): `approvals`.
            Op::ApprovalProve(o) => apv::check_prove(o),
            // A contract wallet's delegate (rule version 19):
            // `wallet_delegates`.
            Op::WalletDelegateSet(o) => wd::check_set(o, h),
            Op::WalletDelegateRenounce(o) => wd::check_renounce(o),
            // Escrow (P61 "Escrow: rule version 11"): `escrow`.
            Op::EscrowCreate(o) => eo::check_create(o, h, rules),
            Op::EscrowFund(o) => eo::check_fund(o, rules),
            Op::EscrowRelease(eo::EscrowRelease { escrow_id })
            | Op::EscrowRefund(eo::EscrowRefund { escrow_id })
            | Op::EscrowCancel(eo::EscrowCancel { escrow_id }) => eo::check_id(escrow_id),
            // Rule version 13 (P61 "Reading Ethereum by proof"): `eth_ops`.
            Op::ExternalCheckpointSubmit(o) => etho::check_checkpoint(o, rules),
            Op::ExternalInputSubmit(o) => etho::check_input(o, rules),
            // Rule version 18 (P61 1.26, "Bridge"): `bridge_ops`.
            Op::BridgeLock(o) => bo::check_lock(o),
            Op::BridgeBurn(o) => bo::check_burn(o),
            Op::BridgeRefund(o) => bo::check_refund(o),
            // Rule version 18 (P61 1.31, "Decision export and delivery
            // jobs"): `delivery_ops`.
            Op::DecisionExport(o) => dlo::check_export(o),
            Op::DeliveryJobFund(o) => dlo::check_fund(o),
            Op::DeliveryFeeClaim(o) => dlo::check_job_id(&o.job_id),
            Op::DeliveryJobSettle(o) => dlo::check_job_id(&o.job_id),
            Op::PaymentHold(o) => crate::holds::check(o, h, rules),
            // Batch payments (rule version 18): `crate::batch`.
            Op::BatchTransfer(o) => crate::batch::check(o, h, rules),
            Op::MixedRequest(o) => o.check(h, rules),
            // P61 "Private groups": `private_groups`.
            Op::PrivateGroupCreate(o) => pg::check_create(o),
            Op::KeyEpochCommit(o) => pg::check_commit(o),
            Op::KeyEpochProposal(o) => pg::check_proposal(o),
            Op::KeyEpochRepair(o) => pg::check_repair(o),
            Op::PrivateGroupRestart(o) => pg::check_restart(o),
            Op::PrivateGroupPayerSet(o) => pg::check_payer_set(o),
        }
    }
}

/// The record fields DELEGATION_SET and DELEGATION_REVOKE share, in field
/// order from `first`, the body's number for `collection` (P61 1.14):
/// `collection` and `delegate` non-zero (0x010D), the use case one the
/// operation takes (0x010A), `allTokens` 0 or 1 (0x010A), and `tokenId`
/// zero when `allTokens` is 1 (0x010D). Rule version 10's manager and
/// renounce bodies share it from their field 3 (`identity_extras`).
pub(crate) fn check_record_fields(
    first: u32,
    collection: &[u8; 20],
    delegate: &[u8; 20],
    use_case_ok: bool,
    all_tokens: u8,
    token_id: &B32,
) -> Result<(), Reject> {
    if *collection == [0; 20] {
        return Err(Reject::field(codes::FIELD_RULE, first, 0));
    }
    if *delegate == [0; 20] {
        return Err(Reject::field(codes::FIELD_RULE, first + 1, 0));
    }
    if !use_case_ok {
        return Err(Reject::field(codes::BAD_ENUM, first + 2, 0));
    }
    if all_tokens > 1 {
        return Err(Reject::field(codes::BAD_ENUM, first + 3, 0));
    }
    if all_tokens == 1 && *token_id != ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, first + 4, 0));
    }
    Ok(())
}

/// DELEGATION_SET's step 6 (P61 1.14), in field order: fields 1 to 5 as
/// `check_record_fields` gives them, with use cases 1 to 17, 997 and 998.
/// `expiry` takes any value.
fn check_delegation_set(o: &DelegationSet) -> Result<(), Reject> {
    check_record_fields(1, &o.collection, &o.delegate, use_case::settable(o.use_case), o.all_tokens, &o.token_id)
}

/// DELEGATION_REVOKE's step 6 (P61 1.14), in field order: `scope` 1 or 2
/// (0x010A, field 1); with principal zero, scope 2 and `holder` the signing
/// wallet's address word (0x010D, field 1); `holder` non-zero, and with
/// principal p and scope 1, p (0x010D, field 2); then fields 3 to 7 as
/// `check_record_fields` gives them, with use cases 1 to 998. Whether a
/// scope-2 holder is a wallet of p is the handler's (0x2121).
fn check_delegation_revoke(o: &DelegationRevoke, h: &TxHeader) -> Result<(), Reject> {
    if !matches!(o.scope, SCOPE_IDENTITY | SCOPE_ADDRESS) {
        return Err(Reject::field(codes::BAD_ENUM, 1, 0));
    }
    if h.principal == ZERO32 && (o.scope != SCOPE_ADDRESS || o.holder != h.key_id) {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.holder == ZERO32 || (h.principal != ZERO32 && o.scope == SCOPE_IDENTITY && o.holder != h.principal) {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    check_record_fields(3, &o.collection, &o.delegate, use_case::revocable(o.use_case), o.all_tokens, &o.token_id)
}

/// An approval's length (CHAIN-SPEC 1.12).
const APPROVAL_BYTES: usize = crate::schema::APPROVAL_BYTES as usize;

/// A bytes32 identifier of body field `field` that must not be zero
/// (CHAIN-SPEC 1.6, 0x010D).
fn non_zero(id: &B32, field: u32) -> Result<(), Reject> {
    if *id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, field, 0));
    }
    Ok(())
}

/// PAYOUT_SET's schema rules (CHAIN-SPEC 1.11, step 6), all 0x010D on field
/// 2: each recipient an ACCOUNT with a non-zero principal or an ADDRESS
/// with a non-zero address word, and a share of at least 1 basis point;
/// recipients strictly ascending by (kind, id); at most
/// `max_payout_recipients`; shares summing to exactly `BPS_WHOLE` unless
/// the list is empty. An undefined kind is 0x010D too, as 1.11 and its
/// reference give it, where P40 would give 0x010A. Whether an ACCOUNT is
/// the account itself, exists and is ACTIVE, and whether the key is the
/// account's, are the handler's.
fn check_payout(o: &PayoutSet, rules: &Rules) -> Result<(), Reject> {
    // Field 2 and the first failing recipient, 1-based, check by check in
    // the reference's order (CHAIN-SPEC 1.11, 5.5): each kind 1 or 2, each
    // ADDRESS id an address word, each id and share non-zero, then each
    // recipient above the one before it. The count and the sum name the
    // list (item 0).
    let at = |i: usize| Err(Reject::field(codes::FIELD_RULE, 2, i as u32 + 1));
    let rs = &o.recipients;
    if let Some(i) = rs.iter().position(|r| !matches!(r.kind, RECIPIENT_PRINCIPAL | RECIPIENT_ADDRESS)) {
        return at(i);
    }
    if let Some(i) = rs.iter().position(|r| r.kind == RECIPIENT_ADDRESS && word_address(&r.id).is_none()) {
        return at(i);
    }
    if let Some(i) = rs.iter().position(|r| r.id == ZERO32 || r.bps == 0) {
        return at(i);
    }
    if let Some(i) = (1..rs.len()).find(|&i| (rs[i].kind, rs[i].id) <= (rs[i - 1].kind, rs[i - 1].id)) {
        return at(i);
    }
    let sum: u32 = rs.iter().map(|r| u32::from(r.bps)).sum();
    if rs.len() > rules.max_payout_recipients || (!rs.is_empty() && sum != BPS_WHOLE) {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    Ok(())
}

/// A body's CID field `field`: empty, or P40 5.2's Cid (`ids::is_cid`),
/// else 0x0111 naming the field. PROFILE_REPLACE's and the AI row's
/// (`ai_ops`).
pub(crate) fn cid_or_empty(c: &[u8], field: u32) -> Result<(), Reject> {
    if c.is_empty() || ids::is_cid(c) {
        Ok(())
    } else {
        Err(Reject::field(codes::BAD_CID, field, 0))
    }
}

fn check_identity_create(o: &IdentityCreate, rules: &Rules) -> Result<(), Reject> {
    let adopting = o.legacy_id != [0; 16];
    if adopting && !rules.legacy_adoption {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if !o.handle.is_empty() {
        if !text::is_handle_at(&o.handle, rules) {
            return Err(Reject::field(codes::BAD_TEXT, 2, 0));
        }
        // Adoption takes the reserved handle, so a body with a `legacyId`
        // has an empty `handle` (CHAIN-SPEC 5.5: 0x010D, field 2).
        if adopting {
            return Err(Reject::field(codes::FIELD_RULE, 2, 0));
        }
        // Rule version 8 (P61, handle claims limited by TDH): a name comes
        // from HANDLE_CLAIM alone, once the identity exists; 0x010D, field 2.
        if rules.handle_limits() {
            return Err(Reject::field(codes::FIELD_RULE, 2, 0));
        }
    }
    cid_or_empty(&o.profile_doc_cid, 3)
}

/// CAPABILITY_GRANT's schema rules (P40 §6.6), in field order. A value P40
/// defines but the rule set doesn't enable is a field rule (0x010D); a
/// value P40 doesn't define, or reserves for a later rule version, is a bad
/// enumeration (0x010A, P40 §3.7 rule 3).
fn check_grant(o: &CapabilityGrant, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    let fr = |f, i| Err(Reject::field(codes::FIELD_RULE, f, i));
    let enum_ = |f, i| Err(Reject::field(codes::BAD_ENUM, f, i));
    // Field 1. A rule set that narrows P40's values refuses every other
    // value with 0x010D, defined or not, as rule version 1 does ("0x010D
    // unless stated", CHAIN-SPEC 1.3); one that keeps P40's whole set
    // refuses an undefined value as P40 does, 0x010A. So for field 11.
    let narrowed = |enabled: &[u8], all: &[u8]| !all.iter().all(|x| enabled.contains(x));
    let key = match o.grantee_kind {
        GRANTEE_KEY => true,
        GRANTEE_PRINCIPAL => false,
        _ if narrowed(&rules.grantee_kinds, &[GRANTEE_KEY, GRANTEE_PRINCIPAL]) => return fr(1, 0),
        _ => return enum_(1, 0),
    };
    if !rules.grantee_kinds.contains(&o.grantee_kind) {
        return fr(1, 0);
    }
    // Field 2: non-zero; a proxy is a principal other than p.
    if o.grantee == ZERO32 || (!key && o.grantee == h.principal) {
        return fr(2, 0);
    }
    // Field 3: a session key's key type (5 and 6 are reserved); 0 for a
    // proxy.
    match (key, o.grantee_key_type) {
        (true, 1 | 2) => {
            if !rules.grantee_key_types.contains(&o.grantee_key_type) {
                return fr(3, 0);
            }
        }
        (true, _) => return enum_(3, 0),
        (false, 0) => {}
        (false, _) => return fr(3, 0),
    }
    // Field 4, the public key, and field 2, the grantee it names, in the
    // reference's order (`check_grant_rule1`). keyType 1: no key, and the
    // grantee an address word (field 2). keyType 2: a key that can be
    // enrolled (`sig::is_enrollable_ed25519_key`), then its KeyId the
    // grantee (field 2). A proxy: no key.
    match (key, o.grantee_key_type) {
        (true, 1) => {
            if !o.grantee_public_key.is_empty() {
                return fr(4, 0);
            }
            if word_address(&o.grantee).is_none() {
                return fr(2, 0);
            }
        }
        (true, _) => {
            let Ok(pk) = <&[u8; 32]>::try_from(o.grantee_public_key.as_slice()) else { return fr(4, 0) };
            if !crate::sig::is_enrollable_ed25519_key(pk) {
                return fr(4, 0);
            }
            if o.grantee != ids::key_id(2, pk) {
                return fr(2, 0);
            }
        }
        (false, _) if !o.grantee_public_key.is_empty() => return fr(4, 0),
        (false, _) => {}
    }
    // Field 5: 1-32 codes the rule set lets a grant list; never P40 §6.6's
    // four (IDENTITY_CREATE, ACCOUNT_CONTROL_CHANGE, CAPABILITY_GRANT and
    // NONCE_SKIP); DISCUSS for session keys only; BALANCE_TRANSFER only
    // with an ASSET budget.
    if o.ops.is_empty() {
        return Err(Reject::field(codes::FIELD_BOUND, 5, 0));
    }
    #[cfg(feature = "test-clock")]
    if o.ops.iter().copied().any(crate::actions::agent_grants::offline)
        && crate::actions::agent_grants::profile(rules).is_some()
    {
        return crate::actions::agent_grants::check(o, h, rules);
    }
    // A code the rule set doesn't list, defined or not, is refused alike
    // (0x010D), so a grant signed today never takes on a meaning a later
    // rule version gives a code (CHAIN-SPEC 1.3, hook 18).
    for (j, &op) in o.ops.iter().enumerate() {
        let item = j as u32 + 1;
        let envelope = registry().op(op).is_some_and(|d| d.form == Form::Envelope);
        let envelope = envelope
            || (op == crate::champion_lifecycle::ACT
                && matches!(rules.joint_version(), 19 | 20)
                && rules.champion_keys()
                && key
                && o.grantee_key_type == 2
                && o.ops.len() == 1
                && if rules.joint_19() {
                    // The grant names the code, never a second transport.
                    // Both current forms must be available and priced.
                    rules.accepts_op(op, crate::champion_lifecycle::PERSONAL_ACT_VERSION)
                        && rules.accepts_op(op, crate::champion_lifecycle::VOTED_ACT_VERSION)
                        && crate::schema::personal_act_registry().op(op).is_some_and(|d| d.form == Form::Envelope)
                        && crate::schema::voted_act_registry().op(op).is_some_and(|d| d.form == Form::Envelope)
                } else {
                    rules.runs(op, 1)
                        && !rules.runs(op, crate::champion_lifecycle::PERSONAL_ACT_VERSION)
                        && !rules.runs(op, crate::champion_lifecycle::VOTED_ACT_VERSION)
                        && crate::schema::devnet_registry().op(op).is_some_and(|d| d.form == Form::Envelope)
                });
        let wallet_only = matches!(
            op,
            code::IDENTITY_CREATE | code::ACCOUNT_CONTROL_CHANGE | code::CAPABILITY_GRANT | code::NONCE_SKIP
        );
        let listable = (envelope || (op == code::DISCUSS && key)) && !wallet_only;
        if !listable || !rules.grant_ops.contains(&op) {
            return fr(5, item);
        }
    }
    let has_asset = o.budgets.iter().any(|b| b.kind == budget::ASSET);
    if o.ops.contains(&code::BALANCE_TRANSFER) && !has_asset {
        return fr(5, 0);
    }
    // Field 6: bits the rule set enables; PROXY_USE on session keys only.
    if o.flags & !rules.grant_flags != 0 || (o.flags & FLAG_PROXY_USE != 0 && !key) {
        return fr(6, 0);
    }
    // Field 7: none where the rule set grants no scopes, as rule version 1
    // (CHAIN-SPEC 1.3); else kinds of P40 §3.5 and non-zero IDs (the set is
    // already unique).
    if !o.scopes.is_empty() && !rules.grant_scopes {
        return fr(7, 0);
    }
    for (j, sc) in o.scopes.iter().enumerate() {
        if !kind::SCOPE_KINDS.contains(&sc.object_kind) || sc.object_id == ZERO32 {
            return fr(7, j as u32 + 1);
        }
    }
    // Field 8: P40 §5.1's budget rules. FEE_CYCLE is reserved.
    for (j, b) in o.budgets.iter().enumerate() {
        let item = j as u32 + 1;
        let enabled = rules.budget_kinds.contains(&b.kind);
        match b.kind {
            budget::REP..=budget::FEE if !enabled => return fr(8, item),
            budget::REP..=budget::FEE_CYCLE if enabled => {}
            _ => return enum_(8, item),
        }
        let asset_ok = match b.kind {
            budget::REP | budget::NIC => b.asset_id == ZERO32,
            budget::ASSET => b.asset_id == rules.currency_asset,
            _ => b.asset_id == rules.currency_asset || (b.asset_id == ZERO32 && rules.allowance_units),
        };
        if !asset_ok || b.limit == 0 {
            return fr(8, item);
        }
        // A (kind, assetId) twice names the first budget that repeats an
        // earlier one (CHAIN-SPEC 5.5).
        if o.budgets[..j].iter().any(|p| (p.kind, p.asset_id) == (b.kind, b.asset_id)) {
            return fr(8, item);
        }
    }
    // A session key's grant names its one fee budget where the rule set
    // asks for it, and a grant listing RATING_SET a REP or NIC budget for
    // its ratings to spend (CHAIN-SPEC 1.3).
    if key && rules.grant_fee_budget_required {
        let fee = o.budgets.iter().filter(|b| b.kind == budget::FEE && b.asset_id == rules.currency_asset).count();
        if fee != 1 {
            return fr(8, 0);
        }
    }
    let rating_budget = o.budgets.iter().any(|b| matches!(b.kind, budget::REP | budget::NIC));
    // P65 section 1: a grant listing PTDH_RATE carries one too, since the
    // grantee rates from the grantor's budget through it. Only the pTDH
    // row's grant codes list 0x0804, so no rule set before it reaches this.
    let rates = o.ops.contains(&code::RATING_SET) || o.ops.contains(&code::PTDH_RATE);
    if key && rules.grant_rating_budget_required && rates && !rating_budget {
        return fr(8, 0);
    }
    // Fields 9, 10: a window; a session key lives at most
    // MAX_SESSION_LIFETIME from its start (the header's notBefore when 0).
    if o.expires_at <= o.not_before {
        return fr(10, 0);
    }
    if key {
        // Compared before any subtraction: a grant that ends at or before
        // the header's notBefore (its own being 0) is refused, not read as
        // a lifetime of zero.
        let start = if o.not_before == 0 { h.not_before } else { o.not_before };
        if start >= o.expires_at || o.expires_at - start > rules.max_session_lifetime_ms {
            return fr(10, 0);
        }
    }
    // Field 11: modes the rule set enables; NONE for a session key; a proxy
    // grant may wait for the proxy's acceptance only where the rule set runs
    // CAPABILITY_ACCEPT, or it would stay offered for ever.
    match o.accept_mode {
        ACCEPT_NONE | ACCEPT_REQUIRED if !rules.accept_modes.contains(&o.accept_mode) => fr(11, 0),
        ACCEPT_NONE => Ok(()),
        ACCEPT_REQUIRED if !key && rules.runs(code::CAPABILITY_ACCEPT, 1) => Ok(()),
        ACCEPT_REQUIRED => fr(11, 0),
        _ if narrowed(&rules.accept_modes, &[ACCEPT_NONE, ACCEPT_REQUIRED]) => fr(11, 0),
        _ => enum_(11, 0),
    }
}

fn check_rating(o: &RatingSet, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    check_rating_fields(o, Some(&h.principal), rules)
}

/// RATING_SET's step-6 rules on its seven fields, `rater` the principal
/// whose own rating the target may not be (field 3). PTDH_RATE passes
/// `None`: its rater is the grant's grantor, which step 6 cannot know, so
/// its handler judges the self-rating (P65 section 6).
pub(crate) fn check_rating_fields(o: &RatingSet, rater: Option<&B32>, rules: &Rules) -> Result<(), Reject> {
    let rep = match o.matter {
        MATTER_REP => true,
        MATTER_NIC => false,
        _ => return Err(Reject::field(codes::BAD_ENUM, 1, 0)),
    };
    // `targetKind` 1 or 2, else 0x010A; and 2, WAVE, only under a rule set
    // with waves and with `matter` 1 ("REP only", P40 §9.1), else 0x010D:
    // both field 2, before the target (5.5, P61 1.15).
    let wave = match o.target_kind {
        TARGET_PRINCIPAL => false,
        TARGET_WAVE if rules.waves() && rep => true,
        TARGET_WAVE => return Err(Reject::field(codes::FIELD_RULE, 2, 0)),
        _ => return Err(Reject::field(codes::BAD_ENUM, 2, 0)),
    };
    // A principal is not p; a wave may be anything non-zero (its
    // controller's own rating is the handler's 0x2701).
    if o.target == ZERO32 || (!wave && Some(&o.target) == rater) {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if rep {
        // Never ALL, the key of the matter's total (P31 §4.5; CHAIN-SPEC
        // 1.6); zero only for a wave, 6529.io's empty wave REP category
        // (P61 1.15), which takes no name.
        if o.category == [0xff; 32] || (o.category == ZERO32 && !wave) {
            return Err(Reject::field(codes::FIELD_RULE, 4, 0));
        }
        if o.category == ZERO32 && !o.category_name.is_empty() {
            return Err(Reject::field(codes::FIELD_RULE, 5, 0));
        }
        if !o.category_name.is_empty() {
            if !text::is_category_name(&o.category_name) {
                return Err(Reject::field(codes::BAD_TEXT, 5, 0));
            }
            if ids::category_id(&o.category_name) != o.category {
                return Err(Reject::field(codes::FIELD_RULE, 5, 0));
            }
        }
    } else {
        if o.category != ZERO32 {
            return Err(Reject::field(codes::FIELD_RULE, 4, 0));
        }
        if !o.category_name.is_empty() {
            return Err(Reject::field(codes::FIELD_RULE, 5, 0));
        }
    }
    if o.value.unsigned_abs() > rules.max_vote_abs {
        return Err(Reject::field(codes::FIELD_BOUND, 6, 0));
    }
    Ok(())
}
