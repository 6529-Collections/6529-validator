//! Typed operation bodies shared by the joint rules and registered extensions.
//! A row describes a schema, wallet class, work budget and execution family.
//! Admission must also verify the exact version under the active rule definition.
use crate::codes::{self, Reject};
use crate::hash::ZERO32;
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::{Fields, Value};
#[cfg(any(test, feature = "test-clock"))]
use crate::versions::Definition;
use crate::wallet_rules::WalletOp;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Assets,
    Audit,
    Champion,
    Governance,
    Works,
    Payments,
    Rights,
    Market,
    Bridge,
    Standing,
}

pub struct Row {
    pub code: u16,
    pub name: &'static str,
    pub primary: &'static str,
    pub wallet: bool,
    class: Option<WalletOp>,
    pub family: Family,
}

#[rustfmt::skip]
pub static ROWS: &[Row] = &[
    Row { code: 0x0906, name: "SPEND_ALLOWANCE_SET", primary: "SpendAllowanceSet", wallet: false, class: Some(WalletOp::Money), family: Family::Assets },
    Row { code: 0x0907, name: "SPEND_ALLOWANCE_REVOKE", primary: "SpendAllowanceRevoke", wallet: false, class: Some(WalletOp::Money), family: Family::Assets },
    Row { code: 0x0908, name: "ALLOWANCE_TRANSFER", primary: "AllowanceTransfer", wallet: false, class: Some(WalletOp::Money), family: Family::Assets },
    Row { code: 0x0b06, name: "HASHLOCK_CREATE", primary: "HashlockCreate", wallet: true, class: Some(WalletOp::Money), family: Family::Bridge },
    Row { code: 0x0b07, name: "HASHLOCK_CLAIM", primary: "HashlockClaim", wallet: true, class: Some(WalletOp::Money), family: Family::Bridge },
    Row { code: 0x0b08, name: "HASHLOCK_REFUND", primary: "HashlockRefund", wallet: true, class: Some(WalletOp::Money), family: Family::Bridge },
    Row { code: 0x0b10, name: "STANDING_OPEN", primary: "StandingOpen", wallet: false, class: Some(WalletOp::Money), family: Family::Standing },
    Row { code: 0x0b11, name: "STANDING_TOPUP", primary: "StandingTopup", wallet: false, class: Some(WalletOp::Money), family: Family::Standing },
    Row { code: 0x0b12, name: "STANDING_STOP", primary: "StandingStop", wallet: false, class: Some(WalletOp::Money), family: Family::Standing },
    Row { code: 0x0b13, name: "STANDING_JOIN", primary: "StandingJoin", wallet: false, class: None, family: Family::Standing },
    Row { code: 0x0b14, name: "STORE_PROVE", primary: "StoreProve", wallet: false, class: None, family: Family::Standing },
    Row { code: 0x0b15, name: "STANDING_CLAIM", primary: "StandingClaim", wallet: false, class: None, family: Family::Standing },
    Row { code: 0x0b16, name: "STANDING_LEAVE", primary: "StandingLeave", wallet: false, class: None, family: Family::Standing },
    Row { code: 0x0b17, name: "STORE_CREATE", primary: "StoreCreate", wallet: false, class: Some(WalletOp::Money), family: Family::Standing },
    Row { code: 0x0b18, name: "STORE_MOVE", primary: "StoreMove", wallet: false, class: Some(WalletOp::Money), family: Family::Standing },
    Row { code: 0x0d03, name: "ETH_CALL_APPROVE", primary: "EthCallApprove", wallet: false, class: None, family: Family::Bridge },
    Row { code: 0x0d04, name: "ETH_LANE_VOID", primary: "EthLaneVoid", wallet: false, class: None, family: Family::Bridge },
    Row { code: 0x1006, name: "PROVIDER_BOND_ADD", primary: "ProviderBondAdd", wallet: true, class: Some(WalletOp::Money), family: Family::Payments },
    Row { code: 0x1007, name: "PROVIDER_EXIT", primary: "ProviderExit", wallet: true, class: Some(WalletOp::Policy), family: Family::Payments },
    Row { code: 0x1008, name: "PROVIDER_BOND_WITHDRAW", primary: "ProviderBondWithdraw", wallet: true, class: Some(WalletOp::Money), family: Family::Payments },
    Row { code: 0x1011, name: "CHANNEL_TOPUP", primary: "ChannelTopup", wallet: true, class: Some(WalletOp::Money), family: Family::Payments },
    Row { code: 0x1014, name: "CHANNEL_CLOSE_START", primary: "ChannelCloseStart", wallet: true, class: Some(WalletOp::Everyday), family: Family::Payments },
    Row { code: 0x1016, name: "PAY_KEYS_UPDATE", primary: "PayKeysUpdate", wallet: true, class: Some(WalletOp::Policy), family: Family::Payments },
    Row { code: 0x1018, name: "DEPOSIT_FUND", primary: "DepositFund", wallet: true, class: Some(WalletOp::Money), family: Family::Payments },
    Row { code: 0x1019, name: "DEPOSIT_UNLOCK", primary: "DepositUnlock", wallet: true, class: Some(WalletOp::Everyday), family: Family::Payments },
    Row { code: 0x101a, name: "DEPOSIT_WITHDRAW", primary: "DepositWithdraw", wallet: true, class: Some(WalletOp::Everyday), family: Family::Payments },
    Row { code: 0x101b, name: "TICKET_REDEEM", primary: "TicketRedeem", wallet: true, class: Some(WalletOp::Money), family: Family::Payments },
    Row { code: 0x1020, name: "ANCHOR_POST", primary: "AnchorPost", wallet: true, class: Some(WalletOp::Everyday), family: Family::Payments },
    Row { code: 0x1030, name: "AUDIT_CHALLENGE", primary: "AuditChallenge", wallet: false, class: Some(WalletOp::Money), family: Family::Audit },
    Row { code: 0x1031, name: "AUDIT_RESPONSE", primary: "AuditResponse", wallet: false, class: Some(WalletOp::Everyday), family: Family::Audit },
    Row { code: 0x1032, name: "AUDIT_VERDICT", primary: "AuditVerdict", wallet: false, class: Some(WalletOp::Everyday), family: Family::Audit },
    Row { code: 0x1033, name: "AUDIT_APPEAL", primary: "AuditAppeal", wallet: false, class: Some(WalletOp::Money), family: Family::Audit },
    Row { code: 0x1035, name: "AUDITOR_JOIN", primary: "AuditorJoin", wallet: false, class: Some(WalletOp::Money), family: Family::Audit },
    Row { code: 0x1036, name: "AUDITOR_UPDATE", primary: "AuditorUpdate", wallet: false, class: Some(WalletOp::Policy), family: Family::Audit },
    Row { code: 0x1037, name: "COMMITMENT_REGISTER", primary: "CommitmentRegister", wallet: false, class: Some(WalletOp::Money), family: Family::Audit },
    Row { code: 0x1038, name: "COMMITMENT_RETIRE", primary: "CommitmentRetire", wallet: false, class: Some(WalletOp::Policy), family: Family::Audit },
    Row { code: 0x1103, name: "CHAMPION_ACT", primary: "ChampionAct", wallet: false, class: Some(WalletOp::Money), family: Family::Champion },
    Row { code: 0x1106, name: "CHARTER_AMEND", primary: "CharterAmend", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x1107, name: "CONSTITUTION_AMEND", primary: "ConstitutionAmend", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x1108, name: "FOUNDER_RESIGN", primary: "FounderResign", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x110a, name: "RUNNER_OPT_IN", primary: "RunnerOptIn", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x110b, name: "WATCHER_REGISTER", primary: "WatcherRegister", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x110c, name: "EXECUTOR_REGISTER", primary: "ExecutorRegister", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x110d, name: "MANDATE_SET", primary: "MandateSet", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x1110, name: "CHAMPION_DISSOLVE", primary: "ChampionDissolve", wallet: false, class: Some(WalletOp::Policy), family: Family::Champion },
    Row { code: 0x1112, name: "KEY_COMMITTEE_RESHARE", primary: "KeyCommitteeReshare", wallet: false, class: Some(WalletOp::Policy), family: Family::Governance },
    Row { code: 0x1113, name: "CHAMPION_VOTE", primary: "ChampionVote", wallet: false, class: Some(WalletOp::Policy), family: Family::Governance },
    Row { code: 0x1114, name: "CHAMPION_FINDING", primary: "ChampionFinding", wallet: false, class: Some(WalletOp::Policy), family: Family::Governance },
    Row { code: 0x1404, name: "ASSET_CONFIGURE", primary: "AssetConfigure", wallet: false, class: Some(WalletOp::Money), family: Family::Assets },
    Row { code: 0x1412, name: "CLASS_CLOSE", primary: "ClassClose", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1414, name: "RECEIPT_REFUSE", primary: "ReceiptRefuse", wallet: true, class: None, family: Family::Works },
    Row { code: 0x1416, name: "CONTROL_OFFER", primary: "ControlOffer", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1417, name: "CONTROL_ACCEPT", primary: "ControlAccept", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1420, name: "ORDER_CANCEL_ALL", primary: "OrderCancelAll", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1421, name: "BATCH_FILL", primary: "BatchFill", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1422, name: "AUCTION_CREATE", primary: "AuctionCreate", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1423, name: "AUCTION_BID", primary: "AuctionBid", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1424, name: "AUCTION_SETTLE", primary: "AuctionSettle", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1425, name: "SALE_BID", primary: "SaleBid", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1426, name: "SALE_SETTLE", primary: "SaleSettle", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1427, name: "RESALE_LOWER", primary: "ResaleLower", wallet: false, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1428, name: "SEALED_COMMIT", primary: "SealedCommit", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1429, name: "SEALED_REVEAL", primary: "SealedReveal", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x142a, name: "SEALED_SETTLE", primary: "SealedSettle", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x142b, name: "BASKET_CREATE", primary: "BasketCreate", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x142c, name: "BASKET_FILL", primary: "BasketFill", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x142d, name: "MATCH_OFFER_CREATE", primary: "MatchOfferCreate", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x142e, name: "MATCH_OFFER_FILL", primary: "MatchOfferFill", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x142f, name: "MARKET_CANCEL", primary: "MarketCancel", wallet: true, class: Some(WalletOp::Money), family: Family::Market },
    Row { code: 0x1431, name: "STATE_FIRE", primary: "StateFire", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1432, name: "MACHINE_SET", primary: "MachineSet", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1433, name: "SCRIPT_SET", primary: "ScriptSet", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1434, name: "BLOB_PUT", primary: "BlobPut", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1435, name: "SEED_TERMS_SET", primary: "SeedTermsSet", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1436, name: "SEED_FINALIZE", primary: "SeedFinalize", wallet: false, class: None, family: Family::Works },
    Row { code: 0x1437, name: "CONSERVE", primary: "Conserve", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1438, name: "ENDOW_PAY", primary: "EndowPay", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1439, name: "ENDOW_DRAW", primary: "EndowDraw", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x143a, name: "ATTEST", primary: "Attest", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x143b, name: "ATTEST_REVOKE", primary: "AttestRevoke", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x143c, name: "ATTEST_ACCEPT", primary: "AttestAccept", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x143d, name: "CATALOGUE_SET", primary: "CatalogueSet", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x143e, name: "INDIVIDUATE", primary: "Individuate", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1440, name: "RIGHT_GRANT", primary: "RightGrant", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1441, name: "RIGHT_END", primary: "RightEnd", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1442, name: "LOCK", primary: "Lock", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1443, name: "UNLOCK", primary: "Unlock", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1447, name: "VAULT_DEPOSIT", primary: "VaultDeposit", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1448, name: "VAULT_WITHDRAW", primary: "VaultWithdraw", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1449, name: "SLOT_EQUIP", primary: "SlotEquip", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x144a, name: "SLOT_REMOVE", primary: "SlotRemove", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x144b, name: "RECIPE_RUN", primary: "RecipeRun", wallet: true, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x144c, name: "COMPOSE_DECLARE", primary: "ComposeDeclare", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x144d, name: "RECIPE_DECLARE", primary: "RecipeDeclare", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x144e, name: "CITE", primary: "Cite", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1450, name: "DISTRIBUTE", primary: "Distribute", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1451, name: "DISTRIBUTION_CLAIM", primary: "DistributionClaim", wallet: true, class: None, family: Family::Rights },
    Row { code: 0x1452, name: "LIEN_SET", primary: "LienSet", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1453, name: "LIEN_FUND", primary: "LienFund", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1454, name: "LIEN_SETTLE", primary: "LienSettle", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1455, name: "LIEN_RELEASE", primary: "LienRelease", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1456, name: "APPROVAL_OPEN", primary: "ApprovalOpen", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1457, name: "APPROVAL_SIGN", primary: "ApprovalSign", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1460, name: "EXPORT", primary: "NftExport", wallet: true, class: Some(WalletOp::Money), family: Family::Bridge },
    Row { code: 0x1461, name: "RETURN", primary: "NftReturn", wallet: true, class: Some(WalletOp::Money), family: Family::Bridge },
    Row { code: 0x1464, name: "ATTESTOR_SET_CREATE", primary: "AttestorSetCreate", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1465, name: "CUSTODY_ATTEST", primary: "CustodyAttest", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1466, name: "SEAL_OPEN", primary: "SealOpen", wallet: false, class: None, family: Family::Rights },
    Row { code: 0x1467, name: "NFT_BRIDGE_OPEN", primary: "NftBridgeOpen", wallet: true, class: Some(WalletOp::Money), family: Family::Bridge },
    Row { code: 0x1468, name: "RECLAIM", primary: "NftReclaim", wallet: true, class: Some(WalletOp::Money), family: Family::Bridge },
];

#[rustfmt::skip]
pub(crate) const ADDITIONS: &[Row] = &[
    Row { code: crate::actions::FOLLOW, name:"STORE_FOLLOW", primary:"StoreFollow", wallet:false, class:Some(WalletOp::Everyday),family:Family::Standing },
    Row { code: crate::actions::POST, name:"CHANNEL_REQUEST_POST", primary:"ChannelRequestPost", wallet:false,class:Some(WalletOp::Money),family:Family::Payments },
    Row { code: crate::actions::FAULT, name:"FAULT_SUBMIT", primary:"FaultSubmit", wallet:false,class:Some(WalletOp::Everyday),family:Family::Audit },
    Row { code: crate::actions::CLAIM, name:"SETTLEMENT_CLAIM", primary:"NftSettlementClaim",wallet:false,class:Some(WalletOp::Money),family:Family::Rights },
    Row { code: 0x1801, name: "PARTY_REPLACE", primary: "NftPartyReplace", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1802, name: "BALLOT_OPEN", primary: "NftBallotOpen", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1803, name: "BALLOT_VOTE", primary: "NftBallotVote", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1804, name: "FIELDS_SET", primary: "NftFieldsSet", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1805, name: "FIELD_WRITE", primary: "NftFieldWrite", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1806, name: "RENEW", primary: "NftRenew", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1807, name: "RULE_LOWER", primary: "NftRuleLower", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1808, name: "EARN_CLAIM", primary: "NftEarnClaim", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1809, name: "STATE_SETTLE", primary: "NftStateSettle", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1840, name: "REACH_DECLARE", primary: "NftReachDeclare", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1841, name: "REACH_NARROW", primary: "NftReachNarrow", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1842, name: "COURT_STOP", primary: "NftCourtStop", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1843, name: "COURT_RELEASE", primary: "NftCourtRelease", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1844, name: "COURT_RECOVER", primary: "NftCourtRecover", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1845, name: "RECOVER_TAKE", primary: "NftRecoverTake", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1846, name: "COURT_PAUSE", primary: "NftCourtPause", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1847, name: "COURT_PAY", primary: "NftCourtPay", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1848, name: "COURT_FINDING", primary: "NftCourtFinding", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1849, name: "REVOKE", primary: "NftRevoke", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x184a, name: "FREEZE", primary: "NftFreeze", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x184b, name: "STOP_CLEAR", primary: "NftStopClear", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1880, name: "ACCOUNT_OPEN", primary: "NftAccountOpen", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1881, name: "ACCOUNT_PAY", primary: "NftAccountPay", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1882, name: "ACCOUNT_DRAW", primary: "NftAccountDraw", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1883, name: "ACCOUNT_EXIT", primary: "NftAccountExit", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1884, name: "ESCROW_OPEN", primary: "NftEscrowOpen", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1885, name: "ESCROW_SUBSCRIBE", primary: "NftEscrowSubscribe", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1886, name: "ESCROW_MEET", primary: "NftEscrowMeet", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1887, name: "ESCROW_BOND", primary: "NftEscrowBond", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1888, name: "ESCROW_DRAW", primary: "NftEscrowDraw", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x1889, name: "ESCROW_SETTLE", primary: "NftEscrowSettle", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x188a, name: "ESCROW_CLAIM", primary: "NftEscrowClaim", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x188b, name: "PAYORDER_SET", primary: "NftPayorderSet", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x188c, name: "PAYORDER_RUN", primary: "NftPayorderRun", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x188d, name: "LIMIT_CONSENT", primary: "NftLimitConsent", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
    Row { code: 0x188e, name: "LIEN_AUCTION", primary: "NftLienAuction", wallet: false, class: Some(WalletOp::Money), family: Family::Rights },
];

pub fn row(code: u16) -> Option<&'static Row> {
    if let Some(row) = ADDITIONS.iter().find(|r| r.code == code) {
        return Some(row);
    }
    ROWS.binary_search_by_key(&code, |r| r.code).ok().map(|i| &ROWS[i])
}

pub(crate) fn nested() -> Vec<(&'static str, Fields)> {
    let mut items = Vec::new();
    items.extend(crate::ai_audit::nested());
    items.extend(crate::nft_works::nested());
    items.extend(crate::ai_payments::nested());
    items.extend(crate::nft_rights::nested());
    items.extend(crate::market_ext::nested());
    items.extend(crate::standing::nested());
    items.extend(crate::beyond::nested());
    items
}

// P61 1.3 and "Where a contract wallet and its delegate sign". Only
// the wallet paths whose account form agrees with the catalogue. A new
// operation must explicitly opt in. No session or embedded proof inherits
// the wallet's authority. The signature list and binding are still checked
// by steps 5, 8 and 9, including who may co-sign a given transaction.
fn contract_path(code: u16, address: bool) -> bool {
    use crate::r19_bridge::{CLAIM, CREATE, REFUND};
    if matches!(code, CREATE | CLAIM | REFUND) {
        return true;
    }
    !address
        && matches!(
            code,
            0x0906..=0x0908
                | 0x0b10..=0x0b18
                | 0x1404
                | 0x1412
                | 0x1416
                | 0x1417
                | 0x1427
                | 0x1431..=0x143e
                | 0x144c..=0x144e
                | 0x1450
                | 0x1452..=0x1457
                | 0x1460
                | 0x1461
                | 0x1464..=0x1468
        )
}

pub(crate) fn wallet_entry(code: u16, h: &TxHeader, rules: &Rules) -> bool {
    h.auth_ref == ZERO32
        && (h.key_type == 1
            || (matches!(rules.joint_version(), 19 | 20)
                && h.rule_version == rules.version
                && rules.runs(code, 1)
                && contract_path(code, h.principal == ZERO32)
                && crate::wallet_delegates::wallet_signer(h.key_type, code, rules)))
}

impl Row {
    // A hashlock or NFT bridge wallet can also act as a bound identity.
    // This changes neither the shared-account list nor the wallet class.
    // The handler binds the asset, owner and fee source to the selected path.
    fn dual_principal(&self) -> bool {
        if self.primary == "RightEnd2" {
            return true;
        }
        use crate::r19_bridge::{CLAIM, CREATE, EXPORT, OPEN, RECLAIM, REFUND, RETURN};
        matches!(self.code, CREATE | CLAIM | REFUND | EXPORT | RETURN | OPEN | RECLAIM)
    }

    fn accepts_principal(&self, address: bool) -> bool {
        self.wallet == address || (!address && self.dual_principal())
    }

    pub fn wallet_class(&self) -> Option<WalletOp> {
        self.class
    }

    pub fn policy_class(&self) -> Option<u8> {
        use crate::shared::class;
        // Identity policy is separate from the signing wallet's own rules.
        if self.code == crate::ops::code::SUBMISSION_CREATE {
            // The second form binds the selected action. Like the original
            // submission it has a wallet class but no identity policy class.
            return None;
        }
        if self.code == 0x1809 {
            // Z-S. Record the state change already due.
            return None;
        }
        if matches!(self.code, 0x1889 | 0x188c) {
            // A-S. The escrow or order already fixes who gets paid.
            return None;
        }
        if matches!(self.code, crate::r19_bridge::CLAIM | crate::r19_bridge::REFUND | crate::r19_bridge::OPEN) {
            return None;
        }
        Some(match self.class? {
            WalletOp::Money => class::MONEY,
            WalletOp::Policy => class::POLICY,
            WalletOp::Everyday => class::EVERYDAY,
            _ => unreachable!("only fixed classes can enter the registry"),
        })
    }

    pub fn fields(&self) -> Option<Fields> {
        if WORK_REVISIONS.iter().any(|row| row.primary == self.primary) {
            return crate::beyond::version_fields(self.code);
        }
        if let Some(fields) = crate::actions::fields(self.code) {
            return Some(fields);
        }
        if self.primary == "ChampionVote2" {
            return Some(crate::champion_governance::advance_fields());
        }
        if self.primary == "MandateSet2" {
            return crate::schema::shared_issuer_registry().fields("MandateSet2Body").cloned();
        }
        if self.primary == "BindRelease" || self.primary == "BindReleaseCancel" {
            let name = if self.primary == "BindRelease" { "BindReleaseBody" } else { "BindReleaseCancelBody" };
            return crate::schema::binding_registry().fields(name).cloned();
        }
        if matches!(self.primary, "CollectionCreate2" | "RightGrant2" | "RightEnd2") {
            return crate::nft_rights::pool::fields(self.code);
        }
        if self.primary == crate::champion_governance::rotation::PRIMARY {
            return Some(crate::champion_governance::rotation::fields());
        }
        if self.primary == "ChampionAct4" {
            return Some(crate::champion_lifecycle::voted::fields());
        }
        if self.primary == "ChampionAct3" {
            return Some(crate::champion_lifecycle::personal_act_fields());
        }
        if self.primary == "HashlockRefund2" {
            return crate::schema::joint_delivery_registry().fields("HashlockRefund2Body").cloned();
        }
        if self.code == CLASS_ADD {
            #[cfg(feature = "test-clock")]
            return crate::schema::declaration_registry().fields("ClassAdd2Body").cloned();
            #[cfg(not(feature = "test-clock"))]
            return crate::schema::joint_registry().fields("ClassAdd2Body").cloned();
        }
        match self.family {
            Family::Assets => crate::r19_assets::fields(self.code),
            Family::Audit => crate::ai_audit::fields(self.code),
            Family::Champion => crate::champion_lifecycle::fields(self.code),
            Family::Governance => crate::champion_governance::fields(self.code),
            Family::Works => crate::nft_works::fields(self.code),
            Family::Payments if self.code == crate::champion_anchor::CODE => Some(crate::champion_anchor::fields()),
            Family::Payments => crate::ai_payments::fields(self.code),
            Family::Rights => crate::nft_rights::fields(self.code),
            Family::Market => crate::market_ext::fields(self.code),
            Family::Bridge => crate::r19_bridge::fields(self.code),
            Family::Standing => crate::standing::fields(self.code),
        }
    }

    /// Base W1 quote. Admission prices the row using the active work table.
    pub fn work(&self) -> u64 {
        self.work_at(crate::work::TrialQuotes::W1)
    }

    pub(crate) fn work_at(&self, quotes: crate::work::TrialQuotes) -> u64 {
        if WORK_REVISIONS.iter().any(|row| row.primary == self.primary) {
            return crate::beyond::version_bounds(self.code).expect("work prices").0;
        }
        if let Some((work, _)) = crate::actions::bounds(self.code) {
            return work;
        }
        match self.primary {
            crate::champion_governance::rotation::PRIMARY => {
                return crate::work::authority::rotation_nominal(quotes.prices())
            }
            "ChampionAct3" => return crate::work::authority::act_nominal(quotes.prices()),
            "ChampionAct4" => return crate::champion_lifecycle::voted::nominal(quotes.prices()),
            _ => {}
        }
        if self.primary == "MandateSet2" {
            return quotes.shared_mandate_base;
        }
        if self.primary == "BindRelease" {
            return 68_500;
        }
        if self.primary == "BindReleaseCancel" {
            return 48_800;
        }
        if matches!(self.primary, "CollectionCreate2" | "RightGrant2" | "RightEnd2") {
            return crate::work::wallet_pool::nominal(self.code);
        }
        if self.code == CLASS_ADD {
            return crate::work::nft::CLASS_ADD;
        }
        match self.family {
            Family::Assets => crate::r19_assets::op_work_at(self.code, quotes),
            Family::Audit => crate::ai_audit::op_work(self.code),
            Family::Champion => crate::champion_lifecycle::op_work(self.code),
            Family::Governance => crate::champion_governance::op_work_at(self.code, quotes),
            Family::Works => crate::nft_works::op_work_at(self.code, quotes),
            Family::Payments if self.code == crate::champion_anchor::CODE => Some(28_600),
            Family::Payments => crate::ai_payments::op_work_at(self.code, quotes),
            Family::Rights => crate::nft_rights::op_work_at(self.code, quotes),
            Family::Market => crate::market_ext::op_work(self.code),
            Family::Bridge => crate::r19_bridge::op_work(self.code),
            Family::Standing => crate::standing::op_work_at(self.code, quotes),
        }
        .expect("an admitted operation needs a budget")
    }

    pub fn state_bytes(&self) -> u64 {
        if WORK_REVISIONS.iter().any(|row| row.primary == self.primary) {
            return crate::beyond::version_bounds(self.code).expect("work bytes").1;
        }
        if let Some((_, bytes)) = crate::actions::bounds(self.code) {
            return bytes;
        }
        match self.primary {
            crate::champion_governance::rotation::PRIMARY => return crate::work::authority::ROTATION_STATE_BYTES,
            "ChampionAct3" => return crate::work::authority::ACT_STATE_BYTES,
            "ChampionAct4" => return crate::champion_lifecycle::voted::STATE_BYTES,
            _ => {}
        }
        if self.primary == "MandateSet2" {
            return 652;
        }
        if self.primary == "BindRelease" {
            return 295;
        }
        if self.primary == "BindReleaseCancel" {
            return 0;
        }
        use crate::work::{nft, wallet_pool};
        match self.primary {
            "CollectionCreate2" => {
                return nft::COLLECTION_BYTES
                    + nft::BAN_BYTES * u64::from(crate::nft_ops::MAX_BANS_CE)
                    + 64
                    + nft::NUMBER_BYTES
                    + nft::COUNTER_BYTES
                    + wallet_pool::create_bytes()
            }
            "RightGrant2" => return wallet_pool::book_bytes(),
            "RightEnd2" => return 0,
            _ => (),
        }
        if self.code == CLASS_ADD {
            return crate::work::nft::CLASS_BYTES + crate::nft_rights::DECLARATION_BYTES;
        }
        match self.family {
            Family::Assets => crate::r19_assets::state_bytes(self.code),
            Family::Audit => crate::ai_audit::state_bytes(self.code),
            Family::Champion => crate::champion_lifecycle::state_bytes(self.code),
            Family::Governance => crate::champion_governance::state_bytes(self.code),
            Family::Works => crate::nft_works::state_bytes(self.code),
            Family::Payments if self.code == crate::champion_anchor::CODE => Some(561),
            Family::Payments => crate::ai_payments::state_bytes(self.code),
            Family::Rights => crate::nft_rights::state_bytes(self.code),
            Family::Market => crate::market_ext::state_bytes(self.code),
            Family::Bridge => crate::r19_bridge::state_bytes(self.code),
            Family::Standing => crate::standing::state_bytes(self.code),
        }
        .expect("an admitted operation needs a budget")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    basket_fill_v2: bool,
    work_version: u16,
    champion_version: u16,
    shared_mandate: bool,
    pool: bool,
    advance: bool,
    code: u16,
    value: Value,
}

// Like other versioned bodies, CLASS_ADD keeps the v1 operation number.
// Keep v2 outside the default operation table and all scheduled definitions.
const CLASS_ADD: u16 = crate::ops::code::CLASS_ADD;
fn pool_row(code: u16) -> &'static Row {
    use crate::nft_rights::{END, GRANT};
    static CREATE: Row = Row {
        code: crate::ops::code::COLLECTION_CREATE,
        name: "COLLECTION_CREATE",
        primary: "CollectionCreate2",
        wallet: false,
        class: Some(WalletOp::Money),
        family: Family::Rights,
    };
    static GIVE: Row = Row {
        code: GRANT,
        name: "RIGHT_GRANT",
        primary: "RightGrant2",
        wallet: false,
        class: Some(WalletOp::Money),
        family: Family::Rights,
    };
    static RELEASE: Row = Row {
        code: END,
        name: "RIGHT_END",
        primary: "RightEnd2",
        wallet: true,
        class: Some(WalletOp::Money),
        family: Family::Rights,
    };
    match code {
        GRANT => &GIVE,
        END => &RELEASE,
        crate::ops::code::COLLECTION_CREATE => &CREATE,
        _ => unreachable!(),
    }
}
static CLASS_ADD_V2: Row = Row {
    code: CLASS_ADD,
    name: "CLASS_ADD",
    primary: "ClassAdd2",
    wallet: false,
    class: Some(WalletOp::Money),
    family: Family::Rights,
};

static DELIVERY: Row = Row {
    code: crate::r19_bridge::REFUND,
    name: "LOCK_DELIVER",
    primary: "HashlockRefund2",
    wallet: true,
    class: Some(WalletOp::Money),
    family: Family::Bridge,
};
static BIND_RELEASE_ROW: Row = Row {
    code: crate::binding_release::OPEN,
    name: "BIND_RELEASE",
    primary: "BindRelease",
    wallet: false,
    class: Some(WalletOp::Money),
    family: Family::Rights,
};
static RELEASE_CANCEL_ROW: Row = Row {
    code: crate::binding_release::CANCEL,
    name: "POWER_CANCEL",
    primary: "BindReleaseCancel",
    wallet: false,
    class: None,
    family: Family::Rights,
};

static ROTATION: Row = Row {
    code: crate::champion_governance::RESHARE,
    name: "KEY_COMMITTEE_RESHARE",
    primary: crate::champion_governance::rotation::PRIMARY,
    wallet: false,
    class: Some(WalletOp::Policy),
    family: Family::Governance,
};
static VOTED_ACT: Row = Row {
    code: crate::champion_lifecycle::ACT,
    name: "CHAMPION_ACT",
    primary: "ChampionAct4",
    wallet: false,
    class: Some(WalletOp::Money),
    family: Family::Champion,
};

static PERSONAL_ACT: Row = Row {
    code: crate::champion_lifecycle::ACT,
    name: "CHAMPION_ACT",
    primary: "ChampionAct3",
    wallet: false,
    class: Some(WalletOp::Money),
    family: Family::Champion,
};

// Unwrap exactly one service verdict. Authority and fee terms have
// independent checks before any reservation is allowed.
fn personal_verdict(value: &Value) -> Option<&Value> {
    let [source, rows, bitmap, aggregate, decision, terms] = value.as_struct()? else { return None };
    let [row] = rows.as_list()? else { return None };
    let fields = row.as_struct()?;
    if source.as_b32()? == ZERO32
        || !(1..=16).contains(&bitmap.as_bytes()?.len())
        || aggregate.as_bytes()?.len() != 96
        || decision.as_bytes()?.len() != 170
        || terms.as_struct()?.len() != 6
        || fields.len() != 16
        || fields[4].as_uint()? != 1
        || fields[11].as_uint()? != 0
        || fields[9].as_b32()? != ZERO32
        || fields[13].as_uint()? != 0
        || fields[15].as_bytes()? != [0; 64]
    {
        return None;
    }
    Some(row)
}

static SHARED_MANDATE: Row = Row {
    code: 0x110d,
    name: "MANDATE_SET",
    primary: "MandateSet2",
    wallet: false,
    class: Some(WalletOp::Money),
    family: Family::Champion,
};

#[rustfmt::skip]
const WORK_REVISIONS:&[Row]=&[
    Row { code: 0x0604, name: "SUBMISSION_CREATE", primary: "SubmissionCreate2", wallet: false, class: Some(WalletOp::Everyday), family: Family::Governance },
    Row { code: 0x1406, name: "POWER_RENOUNCE", primary: "PowerRenounce2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1407, name: "WORK_CREATE", primary: "WorkCreate2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1408, name: "NFT_MINT", primary: "NftMint2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x140b, name: "CONTENT_SET", primary: "ContentSet2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1410, name: "CREATOR_ACCEPT", primary: "CreatorAccept2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1411, name: "CLASS_ADD", primary: "ClassAdd3", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1412, name: "CLASS_CLOSE", primary: "ClassClose2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1415, name: "POWER_CANCEL", primary: "PowerCancel3", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1431, name: "STATE_FIRE", primary: "StateFire2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1432, name: "MACHINE_SET", primary: "MachineSet2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1437, name: "CONSERVE", primary: "Conserve2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1446, name: "BIND_RELEASE", primary: "BindRelease2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1452, name: "LIEN_SET", primary: "LienSet2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
    Row { code: 0x1454, name: "LIEN_SETTLE", primary: "LienSettle2", wallet: false, class: Some(WalletOp::Money), family: Family::Works },
];

pub fn version_row(code: u16, version: u16) -> Option<&'static Row> {
    if !crate::beyond::VERSIONS.contains(&(code, version)) {
        return None;
    }
    WORK_REVISIONS.iter().find(|r| r.code == code)
}

impl Body {
    pub fn work_revision(code: u16, version: u16, body: &Value) -> Option<Self> {
        let row = version_row(code, version)?;
        if body.as_struct()?.len() != crate::beyond::version_fields(row.code)?.len() {
            return None;
        }
        Some(Self {
            basket_fill_v2: false,
            work_version: version,
            champion_version: 0,
            shared_mandate: false,
            pool: false,
            advance: false,
            code,
            value: body.clone(),
        })
    }
    pub fn work_version(&self) -> Option<u16> {
        (self.work_version != 0).then_some(self.work_version)
    }

    /// Only the exact versioned form may select the high-fill checks.
    pub(crate) fn basket_fill_v2(value: &Value) -> Option<Self> {
        let mut body = Self::decode(0x142c, value)?;
        if body.fields().len() != 7 {
            return None;
        }
        body.basket_fill_v2 = true;
        Some(body)
    }

    pub(crate) fn is_basket_fill_v2(&self) -> bool {
        self.basket_fill_v2
    }

    pub(crate) fn vote_advance(value: &Value) -> Option<Self> {
        if value.as_struct()?.len() != 4 {
            return None;
        }
        Some(Self {
            pool: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: 0,
            shared_mandate: false,
            advance: true,
            code: crate::champion_governance::VOTE,
            value: value.clone(),
        })
    }
    pub fn is_vote_advance(&self) -> bool {
        self.advance
    }
    pub fn is_rotation_v3(&self) -> bool {
        (self.code, self.champion_version) == crate::champion_governance::rotation::FORM
            && !self.shared_mandate
            && !self.pool
    }

    pub fn is_voted_act_v4(&self) -> bool {
        self.code == crate::champion_lifecycle::ACT
            && self.champion_version == crate::champion_lifecycle::VOTED_ACT_VERSION
            && !self.shared_mandate
            && !self.pool
    }

    pub(crate) fn rotation_v3(value: &Value) -> Option<Self> {
        crate::champion_governance::rotation::shape(value).ok()?;
        Some(Self {
            advance: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: crate::champion_governance::rotation::VERSION,
            shared_mandate: false,
            pool: false,
            code: crate::champion_governance::RESHARE,
            value: value.clone(),
        })
    }

    pub(crate) fn voted_act_draft(value: &Value) -> Option<Self> {
        crate::champion_lifecycle::voted::shape_draft(value).then(|| Self {
            advance: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: crate::champion_lifecycle::VOTED_ACT_VERSION,
            shared_mandate: false,
            pool: false,
            code: crate::champion_lifecycle::ACT,
            value: value.clone(),
        })
    }

    pub(crate) fn voted_act_v4(value: &Value) -> Option<Self> {
        if !crate::champion_lifecycle::voted::shape(value) {
            return None;
        }
        Some(Self {
            advance: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: crate::champion_lifecycle::VOTED_ACT_VERSION,
            shared_mandate: false,
            pool: false,
            code: crate::champion_lifecycle::ACT,
            value: value.clone(),
        })
    }

    pub fn is_personal_act_v3(&self) -> bool {
        self.champion_version == crate::champion_lifecycle::PERSONAL_ACT_VERSION
            && self.code == crate::champion_lifecycle::ACT
            && !self.pool
            && !self.shared_mandate
    }

    pub(crate) fn personal_act_v3(value: &Value) -> Option<Self> {
        personal_verdict(value)?;
        Some(Self {
            advance: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: crate::champion_lifecycle::PERSONAL_ACT_VERSION,
            shared_mandate: false,
            pool: false,
            code: crate::champion_lifecycle::ACT,
            value: value.clone(),
        })
    }

    pub fn is_shared_mandate_v2(&self) -> bool {
        self.shared_mandate && self.code == 0x110d && !self.pool
    }

    pub(crate) fn shared_mandate_v2(value: &Value) -> Option<Self> {
        let [Value::Bytes(raw)] = value.as_struct()? else { return None };
        if !matches!((raw.first(), raw.get(1), raw.len()), (Some(1), Some(1), 334) | (Some(1), Some(2), 174)) {
            return None;
        }
        Some(Self {
            advance: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: 0,
            shared_mandate: true,
            pool: false,
            code: 0x110d,
            value: value.clone(),
        })
    }

    pub fn is_binding_release(&self) -> bool {
        if self.work_version().is_some() {
            return false;
        }
        matches!(self.code, crate::binding_release::OPEN | crate::binding_release::CANCEL)
    }
    pub fn binding(code: u16, version: u16, value: &Value) -> Option<Self> {
        if !crate::binding_release::FORMS.contains(&(code, version)) {
            return None;
        }
        value.as_struct()?;
        Some(Self {
            advance: false,
            pool: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: 0,
            shared_mandate: false,
            code,
            value: value.clone(),
        })
    }
    pub fn is_pool(&self) -> bool {
        self.pool
    }
    /// Version 2 is an explicit input, never inferred from the shape of a grant.
    pub fn pool_v2(code: u16, value: &Value) -> Option<Self> {
        if value.as_struct()?.len() != crate::nft_rights::pool::fields(code)?.len() {
            return None;
        }
        Some(Self {
            advance: false,
            pool: true,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: 0,
            shared_mandate: false,
            code,
            value: value.clone(),
        })
    }
    pub fn is_delivery(&self) -> bool {
        self.code == crate::r19_bridge::REFUND && self.fields().len() == 10
    }
    pub fn is_class_add_v2(&self) -> bool {
        if self.work_version().is_some() {
            return false;
        }
        self.code == CLASS_ADD
    }
    pub(crate) fn decode(code: u16, value: &Value) -> Option<Body> {
        let fields = value.as_struct()?;
        if code == crate::champion_governance::VOTE && fields.len() != 2 {
            return None;
        }
        if code == CLASS_ADD {
            if fields.len() != 41 {
                return None;
            }
        } else {
            row(code)?;
        }
        Some(Body {
            advance: false,
            pool: false,
            basket_fill_v2: false,
            work_version: 0,
            champion_version: 0,
            shared_mandate: false,
            code,
            value: value.clone(),
        })
    }
    /// Redeeming for less can give up part of a provider's claim.
    /// Use the stricter class unless every ticket requires full payment.
    pub fn wallet_class(&self) -> Option<WalletOp> {
        if self.code == crate::binding_release::CANCEL {
            return Some(WalletOp::Revoke);
        }
        if self.code == 0x101b {
            let full = self.value.as_struct().and_then(|v| v.first()).and_then(Value::as_list).is_some_and(|items| {
                !items.is_empty()
                    && items.iter().all(|item| {
                        matches!(item.as_struct().and_then(|v| v.get(2..4)),
                            Some([Value::Uint(face), Value::Uint(min)]) if face == min)
                    })
            });
            return Some(if full { WalletOp::Everyday } else { WalletOp::Money });
        }
        self.row().wallet_class()
    }
    pub fn row(&self) -> &'static Row {
        if let Some(v) = self.work_version() {
            return version_row(self.code, v).expect("registered work revision");
        }
        if self.is_rotation_v3() {
            return &ROTATION;
        }
        if self.is_voted_act_v4() {
            return &VOTED_ACT;
        }
        if self.is_personal_act_v3() {
            return &PERSONAL_ACT;
        }
        if self.is_shared_mandate_v2() {
            return &SHARED_MANDATE;
        }
        if self.advance {
            static ADVANCE: Row = Row {
                code: crate::champion_governance::VOTE,
                name: "CHAMPION_VOTE",
                primary: "ChampionVote2",
                wallet: false,
                class: Some(WalletOp::Policy),
                family: Family::Governance,
            };
            return &ADVANCE;
        }
        if self.code == crate::binding_release::OPEN {
            return &BIND_RELEASE_ROW;
        }
        if self.code == crate::binding_release::CANCEL {
            return &RELEASE_CANCEL_ROW;
        }
        if self.pool {
            return pool_row(self.code);
        }
        if self.is_delivery() {
            return &DELIVERY;
        }
        if self.is_class_add_v2() {
            return &CLASS_ADD_V2;
        }
        row(self.code).expect("only decoded bodies have a row")
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub(crate) fn fields(&self) -> &[Value] {
        self.value.as_struct().expect("decoded struct")
    }
    pub fn is_constitution_text(&self) -> bool {
        self.code == crate::champion_lifecycle::CONSTITUTION && crate::champion_lifecycle::text_v2_shape(&self.value)
    }
    pub fn check(&self, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
        if let Some(v) = self.work_version() {
            return crate::beyond::check_version(self.code, v, &self.value, h, rules);
        }
        if crate::actions::bounds(self.code).is_some() {
            return crate::actions::check(self.code, &self.value, h, rules);
        }
        if self.is_rotation_v3() {
            return crate::champion_governance::rotation::check(&self.value, h, rules);
        }
        if self.is_voted_act_v4() {
            if !rules.accepts_op(self.code, crate::champion_lifecycle::VOTED_ACT_VERSION) {
                return Err(Reject::new(codes::UNKNOWN_OP));
            }
            return crate::champion_lifecycle::voted::check(&self.value, h, rules);
        }
        if self.is_personal_act_v3() {
            if !rules.accepts_op(self.code, crate::champion_lifecycle::PERSONAL_ACT_VERSION) {
                return Err(Reject::new(codes::UNKNOWN_OP));
            }
            let row = personal_verdict(&self.value).ok_or_else(|| Reject::new(codes::MALFORMED))?;
            return crate::champion_lifecycle::check(self.code, row, h, rules);
        }
        if self.is_shared_mandate_v2() {
            if !rules.joint_19() || !rules.accepts_op(self.code, 2) || rules.version != h.rule_version {
                return Err(Reject::new(codes::UNKNOWN_VERSION));
            }
            // No capability keys or new wallet signing classes.
            if !crate::envelope::wallet_key_type(h.key_type, rules) || h.auth_ref != ZERO32 {
                return Err(Reject::new(codes::WALLET_ONLY_OP));
            }
            if h.principal == ZERO32 {
                return Err(Reject::header(codes::HEADER_RULE, 2));
            }
            let Some([Value::Bytes(raw)]) = self.value.as_struct() else {
                return Err(Reject::new(codes::UNKNOWN_VERSION));
            };
            // Bind the signed network and account before policy or state reads.
            if raw.get(2..34) != Some(&rules.network_id[..]) || raw.get(34..66) != Some(&h.principal[..]) {
                return Err(Reject::field(0x311d, 1, 0));
            }
            return Ok(());
        }
        if self.is_binding_release() {
            return crate::binding_release::check(self.code, &self.value, h, rules).map(|_| ());
        }
        if self.code == crate::champion_governance::VOTE && (self.advance || rules.joint_19()) {
            return crate::champion_governance::member_check(&self.value, if self.advance { 2 } else { 1 }, h, rules);
        }
        if self.is_constitution_text() {
            if !crate::champion_lifecycle::text_enabled(rules) || h.rule_version != rules.version {
                return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
            }
            if h.key_type != 1
                || h.auth_ref != ZERO32
                || h.principal == ZERO32
                || h.fee_mode != 3
                || h.sponsor_ref != ZERO32
                || h.key_id == ZERO32
                || crate::hash::word_address(&h.key_id).is_none()
            {
                return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
            }
            return Ok(());
        }
        let version =
            if self.pool || self.is_class_add_v2() || self.is_delivery() || self.is_basket_fill_v2() { 2 } else { 1 };
        if !rules.accepts_op(self.code, version)
            || !matches!(rules.joint_version(), 19 | 20)
            || h.rule_version != rules.version
        {
            return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
        }
        if self.pool {
            if !rules.private_pool() {
                return Err(Reject::new(codes::UNKNOWN_VERSION));
            }
            return crate::nft_rights::pool::check(self.code, &self.value, h, rules);
        }
        if self.is_class_add_v2() && rules.private_identity_class() {
            if !crate::nft_rights::declarations_enabled(rules)
                || h.key_type != 1
                || h.auth_ref != ZERO32
                || h.principal == ZERO32
                || h.fee_mode != 3
                || h.sponsor_ref != ZERO32
                || h.key_id == ZERO32
                || crate::hash::word_address(&h.key_id).is_none()
            {
                return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
            }
            return crate::nft_rights::Declaration::parse(&self.value, rules).map(|_| ());
        }
        if (rules.private_book() && matches!(self.code, 0x1440..=0x1443))
            || (rules.joint_19() && matches!(self.code, 0x144b..=0x144e))
            || (rules.joint_19() && matches!(self.code, 0x1465 | 0x1466))
            || (rules.private_set() && self.code == 0x1464)
        {
            return crate::nft_rights::check(self.code, &self.value, h, rules);
        }
        if rules.direct_orders() && matches!(self.code, 0x1420 | 0x1421) {
            return crate::market_orders::check(self.code, &self.value, h, rules);
        }
        if rules.joint_19() && matches!(self.code,0x1412|0x1414|0x1416|0x1417|0x1431..=0x1434|0x1437..=0x143e) {
            if h.key_type != 1 || h.auth_ref != ZERO32 {
                return Err(Reject::header(codes::WALLET_ONLY_OP, 3));
            }
            if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
                return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
            }
        }
        if self.code != crate::champion_lifecycle::ACT && !wallet_entry(self.code, h, rules) {
            return Err(Reject::new(codes::WALLET_ONLY_OP));
        }
        if !self.row().accepts_principal(h.principal == ZERO32) {
            return Err(Reject::header(codes::HEADER_RULE, 2));
        }
        if self.is_delivery() {
            if !crate::r19_bridge::delivery_header_in(h, rules) {
                return Err(Reject::new(codes::WALLET_ONLY_OP));
            }
            return crate::r19_bridge::check_delivery(&self.value);
        }
        if self.is_class_add_v2() {
            if !crate::nft_rights::declarations_enabled(rules) {
                return Err(Reject::new(codes::UNKNOWN_VERSION));
            }
            if h.key_type != 1 || h.auth_ref != ZERO32 {
                return Err(Reject::new(codes::WALLET_ONLY_OP));
            }
            return crate::nft_rights::Declaration::parse(&self.value, rules).map(|_| ());
        }
        match self.row().family {
            Family::Assets => crate::r19_assets::check(self.code, &self.value, h, rules),
            Family::Audit => crate::ai_audit::check(self.code, &self.value, h, rules),
            Family::Champion => crate::champion_lifecycle::check(self.code, &self.value, h, rules),
            Family::Governance => crate::champion_governance::check(self.code, &self.value, h, rules),
            Family::Works => crate::nft_works::check(self.code, &self.value, h, rules),
            Family::Payments if self.code == crate::champion_anchor::CODE => {
                crate::champion_anchor::parse(&self.value, h, rules).map(|_| ())
            }
            Family::Payments => crate::ai_payments::check(self.code, &self.value, h, rules),
            Family::Rights => crate::nft_rights::check(self.code, &self.value, h, rules),
            Family::Market => crate::market_ext::check_version(self.code, version, &self.value, h, rules),
            Family::Bridge => crate::r19_bridge::check(self.code, &self.value, h, rules),
            Family::Standing => crate::standing::check(self.code, &self.value, h, rules),
        }
    }
}

#[cfg(any(test, feature = "test-clock"))]
pub(crate) fn extend_definition(d: &mut Definition) {
    crate::champion_keys::open(d);
    for row in ROWS {
        assert!(!d.runs(row.code, 1));
        d.ops.push((row.code, 1));
        if row.code == crate::champion_lifecycle::ACT {
            d.grant_ops.push(row.code);
        } else {
            d.wallet_only_ops.push(row.code);
        }
        if row.wallet {
            d.principal_zero_ops.push(row.code);
            if !row.dual_principal() {
                d.principal_zero_only_ops.push(row.code);
            }
        }
    }
}

#[cfg(any(test, feature = "test-clock"))]
impl Rules {
    /// The local rule set with every fully wired operation in this build.
    pub fn rule19_devnet(network_id: crate::hash::B32) -> Rules {
        crate::schedule::draft_preview(network_id, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The fixture uses no signatures. Body admission cannot stand in for
    // the approval record or the live delegate checks at step 8.
    #[test]
    fn wallet_entries_follow_the_gate_and_keep_session_keys_out() {
        use crate::r19_assets::{SpendAllowanceRevoke, REVOKE};
        use crate::wave_ops::BodyField;
        let mut r = Rules::rule19_devnet([7; 32]);
        for version in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            r.version = version;
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                assert!(!r.private_full_19());
                r.currency_asset = crate::ids::asset_6529();
            }
            assert!(r.private_full_19());
            let payload = SpendAllowanceRevoke { asset_id: r.currency_asset, spender: [2; 32] }.to_value();
            let body = Body::decode(REVOKE, &payload).unwrap();
            for key_type in [1, 3, 24] {
                let h = TxHeader {
                    rule_version: version,
                    principal: [1; 32],
                    key_type,
                    key_id: crate::hash::address_word(&[9; 20]),
                    ..Default::default()
                };
                r.approvals_contract = [0; 20];
                assert_eq!(body.check(&h, &r).is_ok(), key_type == 1);
                r.approvals_contract = [8; 20];
                assert_eq!(body.check(&h, &r).is_ok(), key_type == 1);
                r.approvals_contract = crate::approvals::APPROVALS_CONTRACT;
                assert_eq!(body.check(&h, &r), Ok(()));
                let session = TxHeader { auth_ref: [7; 32], ..h.clone() };
                assert_eq!(body.check(&session, &r), Err(Reject::new(codes::WALLET_ONLY_OP)));
                assert!(body.check(&TxHeader { principal: ZERO32, ..h.clone() }, &r).is_err());
                assert!(body.check(&TxHeader { rule_version: 18, ..h.clone() }, &r).is_err());
                if key_type != 1 {
                    let mut missing = r.clone();
                    missing.key_types.retain(|&k| k != key_type);
                    assert!(body.check(&h, &missing).is_err());
                    let mut absent = r.clone();
                    absent.ops.retain(|&(op, _)| op != REVOKE);
                    assert!(!wallet_entry(REVOKE, &h, &absent));
                }
            }
        }
    }

    #[test]
    fn address_and_bound_routes_keep_distinct_policy_and_signature_checks() {
        use crate::r19_bridge::{CLAIM, CREATE, EXPORT, OPEN, RECLAIM, REFUND, RETURN};
        use crate::shared::class;
        let mut r = Rules::rule19_devnet([7; 32]);
        r.approvals_contract = [8; 20];
        assert!(!crate::approvals::gate_open(&r));
        r.approvals_contract = crate::approvals::APPROVALS_CONTRACT;
        for row in ROWS {
            let dual = [CREATE, CLAIM, REFUND, EXPORT, RETURN, OPEN, RECLAIM].contains(&row.code);
            assert_eq!(row.accepts_principal(true), row.wallet);
            assert_eq!(row.accepts_principal(false), !row.wallet || dual);
            assert_eq!(r.principal_zero_ops.contains(&row.code), row.wallet);
            assert_eq!(r.principal_zero_only_ops.contains(&row.code), row.wallet && !dual);
            if dual {
                let governed = [CREATE, EXPORT, RETURN, RECLAIM].contains(&row.code);
                assert_eq!(row.policy_class(), governed.then_some(class::MONEY));
                assert_eq!(row.wallet_class(), Some(WalletOp::Money));
            }
        }
        for key_type in [3, 24] {
            let bound = TxHeader { rule_version: 19, key_type, principal: [1; 32], ..Default::default() };
            let address = TxHeader { principal: ZERO32, ..bound.clone() };
            for code in [CREATE, CLAIM, REFUND] {
                assert!(wallet_entry(code, &bound, &r) && wallet_entry(code, &address, &r));
            }
            for code in [EXPORT, RETURN, OPEN, RECLAIM] {
                assert!(wallet_entry(code, &bound, &r));
                assert!(!wallet_entry(code, &address, &r));
            }
        }
    }

    #[test]
    fn bound_wallet_checks_do_not_extend_unsettled_or_address_only_operations() {
        let mut r = Rules::rule19_devnet([7; 32]);
        r.approvals_contract = [8; 20];
        assert!(!crate::approvals::gate_open(&r));
        r.approvals_contract = crate::approvals::APPROVALS_CONTRACT;
        for key_type in [3, 24] {
            let bound = TxHeader { rule_version: 19, key_type, principal: [1; 32], ..Default::default() };
            let address = TxHeader { principal: ZERO32, ..bound.clone() };
            for code in [0x0906, 0x0b14, 0x1412, 0x1427, 0x1435, 0x1454] {
                assert!(wallet_entry(code, &bound, &r));
                assert!(!wallet_entry(code, &address, &r));
            }
            for code in [0x0d03, 0x0d04, 0x1006, 0x1030, 0x1103, 0x1113, 0x1414, 0x1420, 0x1442, 0xffff] {
                assert!(!wallet_entry(code, &bound, &r));
                assert!(!wallet_entry(code, &address, &r));
            }
        }
    }

    #[test]
    fn rule19_links_only_distinct_bounded_rehearsal_operations() {
        let r = Rules::rule19_devnet([7; 32]);
        let historical = crate::schema::registry();
        let registry = crate::schema::devnet_registry();
        assert_eq!(r.faults(), Vec::<String>::new());
        assert!(ROWS.windows(2).all(|pair| pair[0].code < pair[1].code));
        let mut switched = r.clone();
        switched.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        switched.currency_asset = crate::ids::asset_6529();
        assert!(r.private_full_19() && switched.private_full_19());
        let prior = crate::versions::definition(19).unwrap();
        let current = crate::versions::definition(20).unwrap();
        assert_eq!(prior.ops.len(), 213);
        assert_eq!(current.ops.len(), 308);
        assert!(current.ops.starts_with(&prior.ops));
        assert_eq!(crate::versions::definition(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap(), current);
        for row in ROWS {
            assert!(r.runs(row.code, 1));
            assert!(!r.runs(row.code, 2));
            assert_eq!(r.grant_ops.contains(&row.code), row.code == crate::champion_lifecycle::ACT);
            assert!(historical.op(row.code).is_none());
            for v in 1..=18 {
                assert!(!crate::versions::definition(v).unwrap().runs(row.code, 1));
            }
            // Compare declarations separately from execution on the rehearsal network.
            let declared = matches!(
                row.code,
                0x0906..=0x0908
                    | 0x0b06..=0x0b08
                    | 0x0b10..=0x0b18
                    | 0x1006..=0x1008
                    | 0x1011 | 0x1014 | 0x1016 | 0x1018..=0x101b | 0x1020
                    | 0x1106 | 0x1108 | 0x110a..=0x110c | 0x1110 | 0x1113 | 0x1114
                    | 0x1404 | 0x1412 | 0x1414 | 0x1416 | 0x1417
                    | 0x1420 | 0x1421 | 0x1427
                    | 0x1431..=0x1434 | 0x1437..=0x143e
                    | 0x1440..=0x1443 | 0x144b..=0x144e | 0x1464..=0x1466
            );
            for v in [19, 20, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let d = crate::versions::definition(v).unwrap();
                let added = v >= 20 && crate::actions::direct(row.code);
                assert_eq!(d.runs(row.code, 1), declared || added, "{v}: {:04x}", row.code);
                for ver in [3, 4] {
                    assert_eq!(d.runs(row.code, ver), row.code == 0x1103 || (row.code == 0x1112 && ver == 3));
                }
                assert!(!d.runs(row.code, 5));
                assert_eq!(
                    d.runs(row.code, 2),
                    matches!(row.code, 0x0b08 | 0x1107 | 0x110d | 0x1113 | 0x1440 | 0x1441)
                        || (v >= 20
                            && matches!(
                                row.code,
                                0x1412 | 0x142c | 0x1431 | 0x1432 | 0x1437 | 0x1446 | 0x1452 | 0x1454
                            ))
                );
            }
            // The Champion batch belongs only to the scheduled network.
            let private = !matches!(row.code, crate::champion_anchor::CODE | crate::champion_governance::finding::CODE);
            assert_eq!(r.accepts_op(row.code, 1), private);
            assert_eq!(switched.accepts_op(row.code, 1), private);
            assert!(!switched.runs(row.code, 2));
            assert_eq!(registry.primary_type(row.code, 1), Some(row.primary));
            assert_eq!(registry.primary_type(row.code, 2), None);
            assert_ne!(registry.type_hash(row.primary), ZERO32);
            assert!(row.work() > 0);
            assert_eq!(crate::work::base_op_work_in(row.code, &r), private.then(|| row.work()));
            let _ = row.state_bytes();
        }
    }
}

#[cfg(all(test, feature = "test-clock"))]
#[test]
fn wallet_pool_version_is_explicit() {
    use crate::schema::{wallet_pool_registry, wire_registry};
    for (c, p, n, w, b) in [
        (0x1405, "CollectionCreate2", 5, 68000, 3309),
        (0x1440, "RightGrant2", 11, 66100, 213),
        (0x1441, "RightEnd2", 5, 53700, 0),
    ] {
        assert!(wire_registry().primary_type(c, 2).is_none());
        assert_eq!(wallet_pool_registry().primary_type(c, 2), Some(p));
        let row = pool_row(c);
        assert_eq!(row.fields().unwrap().len(), n);
        assert_eq!((row.work(), row.state_bytes()), (w, b));
        assert!(row.accepts_principal(false));
        assert_eq!(row.accepts_principal(true), c == 0x1441);
        let placeholder = Value::Struct(vec![Value::Uint(0); n]);
        let v = Body::pool_v2(c, &placeholder).unwrap();
        assert!(v.is_pool());
        assert!(!Body::decode(c, &placeholder).is_some_and(|b| b.is_pool()));
    }
}

#[cfg(test)]
mod personal_act_tests {
    use super::*;
    use crate::champion_lifecycle::ACT;

    #[test]
    fn payment_registry_has_one_version_and_no_legacy_alias() {
        let reg = crate::schema::personal_act_registry();
        for version in 0..=4 {
            assert_eq!(reg.primary_type(ACT, version), (version == 3).then_some("ChampionAct3"));
        }
        assert_eq!(reg.fields("ChampionActVerdict").unwrap().len(), 16);
        assert_eq!(reg.fields("ChampionAct3Body").unwrap().len(), 6);
        assert_eq!(reg.fields("ChampionNetworkFeeTerms").unwrap().len(), 6);
        assert_eq!(crate::schema::registry().primary_type(ACT, 3), None);
        assert_eq!(crate::schema::devnet_registry().primary_type(ACT, 3), None);
        assert_eq!(crate::schema::devnet_registry().primary_type(ACT, 1), Some("ChampionAct"));
        assert_eq!(PERSONAL_ACT.policy_class(), Some(crate::shared::class::MONEY));
    }

    #[test]
    fn personal_act_deliberately_has_no_reviewer() {
        let mut columns = vec![Value::Uint(0); 16];
        columns[4] = Value::Uint(1);
        columns[9] = Value::b32(&ZERO32);
        columns[15] = Value::Bytes(vec![0; 64]);
        let body = |c: Vec<Value>| {
            Value::Struct(vec![
                Value::b32(&[1; 32]),
                Value::List(vec![Value::Struct(c)]),
                Value::Bytes(vec![1]),
                Value::Bytes(vec![1; 96]),
                Value::Bytes(vec![1; 170]),
                Value::Struct(vec![Value::Uint(0); 6]),
            ])
        };
        for n in 0..8 {
            let mut changed = columns.clone();
            if n & 1 != 0 {
                changed[9] = Value::b32(&[1; 32]);
            }
            if n & 2 != 0 {
                changed[13] = Value::Uint(1);
            }
            if n & 4 != 0 {
                changed[15] = Value::Bytes(vec![1; 64]);
            }
            assert_eq!(Body::personal_act_v3(&body(changed)).is_some(), n == 0);
        }
        for len in [0, 1, 63, 65] {
            columns[15] = Value::Bytes(vec![0; len]);
            assert!(Body::personal_act_v3(&body(columns.clone())).is_none());
        }
    }

    #[test]
    fn payment_catalogue_requires_registered_version_and_session_grant() {
        for version in [18, 19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let d = crate::versions::definition(version).unwrap();
            assert_eq!(d.ops.contains(&(ACT, 3)), version >= 19);
            assert_eq!(d.ops.contains(&(ACT, 4)), version >= 19);
            assert_eq!(d.grant_ops.contains(&ACT), version >= 19);
            assert!(!d.wallet_only_ops.contains(&ACT));
            assert!(!d.ops.contains(&(ACT, 1)));
        }
        let legacy = Value::Struct(vec![Value::Uint(1); 16]);
        assert!(Body::personal_act_v3(&legacy).is_none());
        assert!(!Body::decode(ACT, &legacy).is_some_and(|b| b.is_personal_act_v3()));
    }
}

#[cfg(test)]
mod shared_mandate_tests {
    use super::*;

    fn terms(format: u8, verb: u8, len: usize) -> Value {
        let mut bytes = vec![0; len];
        bytes[..2].copy_from_slice(&[format, verb]);
        Value::Struct(vec![Value::Bytes(bytes)])
    }

    #[test]
    fn direct_mandate_has_one_explicit_version_and_closed_wire_lengths() {
        use crate::ops::Op;
        let registry = crate::schema::shared_issuer_registry();
        assert_eq!(registry.primary_type(0x110d, 1), None);
        assert_eq!(registry.primary_type(0x110d, 2), Some("MandateSet2"));
        assert_eq!(registry.primary_type(0x110d, 3), None);
        assert_eq!(crate::schema::registry().primary_type(0x110d, 2), None);
        assert_eq!(crate::schema::devnet_registry().primary_type(0x110d, 2), None);
        for (verb, len) in [(1, 334), (2, 174)] {
            let value = terms(1, verb, len);
            let direct = Body::shared_mandate_v2(&value).unwrap();
            assert!(direct.is_shared_mandate_v2());
            assert_eq!(direct.row().policy_class(), Some(crate::shared::class::MONEY));
            assert_eq!(direct.row().state_bytes(), 652);
            let op = Op::Devnet(direct);
            assert_eq!((op.code(), op.version()), (0x110d, 2));
            // A version-one decoder must never infer the direct action.
            assert!(!Body::decode(0x110d, &value).is_some_and(|b| b.is_shared_mandate_v2()));
            for other in [
                terms(1, verb, len - 1),
                terms(1, verb, len + 1),
                terms(1, 3 - verb, len),
                terms(2, verb, len),
                terms(1, 0, len),
            ] {
                assert!(Body::shared_mandate_v2(&other).is_none());
            }
        }
        assert!(Body::shared_mandate_v2(&Value::Struct(vec![])).is_none());
    }
}
