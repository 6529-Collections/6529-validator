//! Delayed large payments (P61, "Delayed large payments: rule version 17"):
//! the parts with no state. chain-exec's `holds` reads and writes the
//! records.
//!
//! From the rule version whose definition opens PAYMENT_HOLD (0x0142,
//! `open`), a wallet W with an EVERYDAY rule in its policy in force can no
//! longer be emptied in one block by signers that meet MONEY: what they
//! send within a rolling window of `holdWindowFactor` x `dailyLimit` a day
//! goes at once, anything more waits `holdDelayMs` as a hold, which the
//! signers that stop a waiting change may cancel until it is sent.
//!
//! - **What counts** (`count`): an operation that can debit W's currency
//!   counts its most, by the table, keyed by the row that opens it. The
//!   match over `Op` has no wildcard: a row that opens a new operation
//!   doesn't build until it says what the operation counts.
//! - **The window** (`window_fits`): 1.29's EVERYDAY arithmetic at size Q,
//!   compared exactly; a count past u128 never fits.
//! - **PAYMENT_HOLD** (`PaymentHold`): HOLD records a held operation of
//!   W's, CANCEL removes one or all; step 6 here (`check`), its class in
//!   `wallet_rules`.
//! - **holdId and the stamp** (`hold_id`, `stamp`): what a send matches,
//!   and what keeps W's holds live while who can send or cancel them is
//!   unchanged.
//! - **Prices** (5.4): the reads, the hashes' estimates and the bound's
//!   state bytes.
//!
//! How to add an arm, for a row that opens an operation that can debit
//! W's currency: give its variant its arm in `count`, the count (the most
//! it can take of the currency from W's address) and the body field its
//! refusals name. `debits_currency` follows from it. A count that needs a
//! record (as POOL_ADD_LIQUIDITY reads its Pool) adds that read to step 9's
//! reads and to the bound in the same row, at 3,700. An operation that
//! can't debit W's currency, or a fee to FEE_POOL, goes with the others
//! that count nothing, with a line saying why. Never add a wildcard.

use crate::codes::{self, Reject};
use crate::hash::{keccak256, tag, Abi, B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::Op;
use crate::params::{key_type, Param};
use crate::rules::Rules;
use crate::schema::Value;
use crate::shared::{class, node, PolicyNode};
use crate::versions::Definition;
use crate::wallet_rules::WalletPolicy;
// Every read of the section is at the cold read price, 3,700.
use crate::work::COLD_PRESENT_READ;

/// PAYMENT_HOLD's opType.
pub const PAYMENT_HOLD: u16 = crate::ops::code::PAYMENT_HOLD;
/// PAYMENT_HOLD's actions.
pub const HOLD: u8 = 1;
pub const CANCEL: u8 = 2;

/// The queue item that ends a hold (5.8, queue 1): `objectRef` W's address
/// word, `data` the holdId and uint64 endMs.
pub const HOLD_END: u16 = 0x0F41;
/// HOLD_END's data: the holdId and endMs.
pub const HOLD_END_DATA_BYTES: usize = 40;

/// A day, in ms.
pub const DAY_MS: u64 = 86_400_000;
/// The live holds a wallet may have.
pub const MAX_HOLDS: usize = 4;
/// The safety-tip bucket is `dailyLimit` / 10.
pub const SAFETY_DIVISOR: u128 = 10;
/// 3.2 [16]: `holdWindowFactor` at most 40, so the refill's product stays
/// below 2^128 for every `dailyLimit` below 2^96.
pub const HOLD_WINDOW_FACTOR_MOST: u16 = 40;

/// The row's keys (3.2 [16]), ascending: holdWindowFactor, holdDelayMs and
/// holdLifeMs. No rule version before the row that opens `open` registers
/// them, nor does rule set L; that row takes them in its `keys_added`, and
/// its entry sets them (`entry_params`).
pub const KEYS_HOLDS: [u16; 3] = [0x0691, 0x0692, 0x0693];

/// Whether `key` is one of the row's keys (`KEYS_HOLDS`).
pub const fn is_holds_key(key: u16) -> bool {
    matches!(key, 0x0691..=0x0693)
}

/// The entry's values: a window of 10 days' limit, a hold due 2 days after
/// it is made and sendable for 7 days.
pub const HOLD_WINDOW_FACTOR: u16 = 10;
pub const HOLD_DELAY_MS: u64 = 172_800_000;
pub const HOLD_LIFE_MS: u64 = 604_800_000;
pub const ENTRY: [(u16, u128); 3] =
    [(0x0691, HOLD_WINDOW_FACTOR as u128), (0x0692, HOLD_DELAY_MS as u128), (0x0693, HOLD_LIFE_MS as u128)];

/// The entry's params, each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_HOLDS));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// The row's one operation and its opVersion.
pub const OPS: [(u16, u16); 1] = [(PAYMENT_HOLD, 1)];

/// Opens delayed large payments in `d`: PAYMENT_HOLD at opVersion 1, a
/// wallet's own (wallet-only), with principal zero or for an identity W is
/// bound to, and the definition's `payment_holds`, which every rule of the
/// section reads (`Rules::payments_held`). The row that calls it takes
/// `KEYS_HOLDS` in its `keys_added` and `entry_params` in its entry. Rule
/// version 17's row calls it; no earlier row does. Opening it twice
/// changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for (c, v) in OPS {
        if !d.ops.contains(&(c, v)) {
            d.ops.push((c, v));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
    }
    d.payment_holds = true;
}

// ---------------------------------------------------------------- the body

/// PAYMENT_HOLD's body, `PaymentHoldBody(uint8 action, uint16 opType, uint8
/// opVersion, bytes body, bytes32 holdId)`: HOLD carries the held
/// operation's type, version and body bytes and a zero holdId; CANCEL a
/// zero type and version, no body, and the hold's holdId, or zero for all
/// of W's holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentHold {
    pub action: u8,
    pub op_type: u16,
    pub op_version: u8,
    pub body: Vec<u8>,
    pub hold_id: B32,
}

/// The held body's CE maximum, as the reference's schema has it;
/// `maxTxBytes` bounds it in fact.
pub const MAX_HELD_BODY_BYTES: u32 = 65_536;

impl PaymentHold {
    pub fn from_fields(f: &[Value]) -> Option<PaymentHold> {
        let [action, op_type, op_version, body, hold_id] = f else { return None };
        Some(PaymentHold {
            action: action.as_uint()?.try_into().ok()?,
            op_type: op_type.as_uint()?.try_into().ok()?,
            op_version: op_version.as_uint()?.try_into().ok()?,
            body: body.as_bytes()?.to_vec(),
            hold_id: hold_id.as_b32()?,
        })
    }

    pub fn fields(&self) -> Vec<Value> {
        vec![
            Value::Uint(self.action.into()),
            Value::Uint(self.op_type.into()),
            Value::Uint(self.op_version.into()),
            Value::Bytes(self.body.clone()),
            Value::b32(&self.hold_id),
        ]
    }

    /// The held operation, typed, when the body decodes as its own
    /// operation's: `None` for a CANCEL or a body that doesn't.
    pub fn held(&self) -> Option<Op> {
        if self.action != HOLD {
            return None;
        }
        let v = crate::envelope::decode_body_bytes(self.op_type, self.op_version.into(), &self.body).ok()?;
        Op::from_value(self.op_type, &v)
    }
}

/// PAYMENT_HOLD's step 6 under header `h` and rule set `rules`:
/// - `action` 1 or 2, else 0x010A field 1;
/// - HOLD: a zero holdId, else 0x010A field 5; the held operation one the
///   rule set opens, else 0x010A field 2; its body one of its own
///   operation's, decoding as step 1 reads a body, else the decoder's code
///   naming field 4; and that body passing its own operation's step 6, its
///   refusals naming its own fields. A held PAYMENT_HOLD passes its own
///   fields' rules only, never its held body's: step 9 refuses it as no
///   payment (0x0432, field 2), and no hold nests holds to any depth;
/// - CANCEL: a zero opType (field 2) and opVersion (field 3) and an empty
///   body (field 4), else 0x010A naming it.
pub fn check(o: &PaymentHold, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    check_at(o, h, rules, true)
}

fn check_at(o: &PaymentHold, h: &TxHeader, rules: &Rules, deep: bool) -> Result<(), Reject> {
    let bad = |field: u32| Err(Reject::field(codes::BAD_ENUM, field, 0));
    match o.action {
        HOLD => {
            if o.hold_id != ZERO32 {
                return bad(5);
            }
            if !rules.runs(o.op_type, o.op_version.into()) {
                return bad(2);
            }
            // A held PAYMENT_HOLD's own held body is never read.
            if !deep {
                return Ok(());
            }
            let v = crate::envelope::decode_body_bytes(o.op_type, o.op_version.into(), &o.body)
                .map_err(|c| Reject::field(c, 4, 0))?;
            let held = Op::from_value(o.op_type, &v).ok_or(Reject::field(codes::BAD_ENUM, 2, 0))?;
            match &held {
                Op::PaymentHold(inner) => check_at(inner, h, rules, false),
                other => other.check(h, rules),
            }
        }
        CANCEL => {
            if o.op_type != 0 {
                return bad(2);
            }
            if o.op_version != 0 {
                return bad(3);
            }
            if !o.body.is_empty() {
                return bad(4);
            }
            Ok(())
        }
        _ => bad(1),
    }
}

// ------------------------------------------------------------- what counts

/// A payment's count and the body field its refusals name (0x0217's and
/// OVER_WINDOW's detail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count {
    pub amount: u128,
    pub field: u32,
}

/// What `op` counts in a window (the section's table): `Ok(Some)` for a
/// payment, its most and the field its refusals name; `Ok(None)` for an
/// operation that can't debit W's currency, or that pays only a fee; and
/// 0x0432 NOT_A_PAYMENT, detail 0, for one that can and has no row in the
/// table, as the table fails closed. Only BALANCE_TRANSFER of the currency
/// (row 9) can debit W's currency on the rows up to rule version 10; row 11
/// adds escrow's create and fund and a fee sponsor's set; rows 12 to 15 add
/// RECEIPT_ACCEPT with a fee, ORDER_FILL and CHANNEL_OPEN, and one the
/// table has no row for, a BUY ORDER_CREATE in the currency, which it
/// refuses; row 18 adds BATCH_TRANSFER of the currency. Each later row's
/// arm comes with that row's operation.
/// POOL_ADD_LIQUIDITY needs its Pool record. Use count_read.
pub fn count(op: &Op, rules: &Rules) -> Result<Option<Count>, Reject> {
    count_read(op, rules, None)
}

/// What step 9 read for a count that needs a record: POOL_ADD_LIQUIDITY's
/// Pool record, its (assetA, assetB), or `None` when the pool doesn't
/// exist.
pub type PoolRead = Option<(B32, B32)>;

/// `count`, with the record a count needs as step 9 read it (`pool`):
/// POOL_ADD_LIQUIDITY counts the currency side's maximum, which only its
/// Pool record names (rule version 19, "Pools" and this section's table):
/// `maxA`, body field 2, for a pool whose assetA is the currency, `maxB`,
/// field 3, for its assetB; nothing for another pool, or none, whose
/// handler then fails. With no read (`pool` `None`) the table can't say
/// what it counts and fails closed, 0x0432 detail 0. Step 9 reads the
/// record, at 3,700, only for a POOL_ADD_LIQUIDITY of W under MONEY and
/// for a HOLD of one (`hold_op_work`).
pub fn count_read(op: &Op, rules: &Rules, pool: Option<PoolRead>) -> Result<Option<Count>, Reject> {
    Ok(match op {
        // Row 9: BALANCE_TRANSFER of the currency, its amount, body field 2.
        Op::BalanceTransfer(t) => (t.asset_id == rules.currency_asset).then_some(Count { amount: t.amount, field: 2 }),
        // A fee, which is no payment: an IDENTITY_MERGE's reserve, U x
        // unitFee, goes only to FEE_POOL or back to its payer.
        Op::IdentityMerge(_) => None,
        // A hold records an operation and moves nothing; a held one counts
        // when it is sent.
        Op::PaymentHold(_) => None,
        // Money in, never out: a claim of pending credits or awards.
        Op::PendingClaim(_) | Op::AwardClaim(_) => None,
        // A redirect of value that moves none: payout routes, award
        // delivery and delegations (the section's "not held").
        Op::PayoutSet(_)
        | Op::AwardDeliverySet(_)
        | Op::DelegationSet(_)
        | Op::DelegationRevoke(_)
        | Op::DelegationManagerSet(_)
        | Op::DelegationManagerRevoke(_)
        | Op::DelegationRenounce(_) => None,
        // A shared account's proposals pay from the account, not from W.
        Op::ProposalCreate(_) | Op::ProposalApprove(_) | Op::ProposalExecute(_) => None,
        // Policies, recovery, stops and locks: no balance moves.
        Op::PolicySet(_)
        | Op::PolicySet2(_)
        | Op::RecoveryStart(_)
        | Op::RecoveryStart2(_)
        | Op::SharedCreate(_)
        | Op::PolicyCancel(_)
        | Op::WalletLock(_) => None,
        // Identities, handles, profiles and statements: their fees only.
        Op::IdentityCreate(_)
        | Op::ProfileReplace(_)
        | Op::HandleClaim(_)
        | Op::HandleRelease(_)
        | Op::AccountControlChange(_)
        | Op::IdentityKeep
        | Op::IdentityLeave
        | Op::IdentityJoin(_)
        | Op::IdentityRemove(_)
        | Op::IdentityExit(_)
        | Op::IdentityMergeStep(_)
        | Op::ProfileStatementSet(_)
        | Op::ProfileStatementRemove(_) => None,
        // Nonces, grants and ratings: no balance moves (a grant's budget
        // spends nothing until its key signs, and a session key signs no
        // transfer).
        Op::NonceSkip(_)
        | Op::CapabilityGrant(_)
        | Op::CapabilityAccept(_)
        | Op::CapabilityRevoke(_)
        | Op::RatingSet(_) => None,
        Op::MixedRequest(o) => {
            if !o.ordinary(rules) {
                return Err(Reject::new(codes::NOT_A_PAYMENT));
            }
            None
        }
        // Rule version 7's groups, waves and decisions: no balance moves.
        Op::GroupCreate(_)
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
        | Op::DecisionArchive(_) => None,
        // Rule version 17's submission edits: an edit "moves no value and
        // changes no rights", and no deposit or fee of the entry moves
        // (the draft rules; holds.NOT_PAYMENTS,
        // holds.py line 176).
        Op::SubmissionEdit(_) => None,
        // Curation (P61 "Curation", proposed): a curation holds no money,
        // and "None of the four is a payment" (the draft rules lines 32298-32299
        //); holds.py lists them among NOT_PAYMENTS.
        Op::CurationCreate(_)
        | Op::CurationReplace(_)
        | Op::CurationClose(_)
        | Op::CurationEntrySet(_)
        | Op::CurationPostSet(_) => None,
        // The pTDH row: TDH, not the currency.
        Op::PtdhGrant(_) | Op::PtdhRevoke(_) | Op::PtdhEndSet(_) | Op::PtdhRate(_) => None,
        // The AI row's providers and serving keys: no balance moves.
        Op::ProviderRegister(_) | Op::ProviderUpdate(_) | Op::ServingGrant(_) => None,
        // Escrow (row 11): a create of the currency moves its
        // `initialAmount`, body field 4, from W's address to the escrow's
        // holder (step 6 refuses any other asset). A fund moves its
        // `amount`, body field 2: its handler refuses an escrow of another
        // asset (0x2B07), so the count is exact for every fund that runs,
        // and step 9 reads no Escrow.
        Op::EscrowCreate(o) => {
            (o.asset_id == rules.currency_asset).then_some(Count { amount: o.initial_amount, field: 4 })
        }
        Op::EscrowFund(o) => Some(Count { amount: o.amount, field: 2 }),
        // A release, refund or cancel pays out of the escrow's own holder,
        // never W's address: the create and the funds counted its money as
        // it left W.
        Op::EscrowRelease(_) | Op::EscrowRefund(_) | Op::EscrowCancel(_) => None,
        // Fee sponsors (row 11): a set moves its `totalCap`, body field 5,
        // of the currency from W's address to its allowance: the
        // allowance's funding, which counts whatever its flags.
        Op::FeeSponsorSet(o) => Some(Count { amount: o.total_cap, field: 5 }),
        // A revoke returns the allowance's balance to W.
        Op::FeeSponsorRevoke(_) => None,
        // Rows 12 to 15, by P61's "What counts" (the draft rules lines
        // 28071-28153), each checked against its handler in
        // chain-exec (src/handlers unless named).
        //
        // RECEIPT_ACCEPT with a fee (row 12): its `fee`, body field 2
        // (line 28098). With `fee` 0 it only brings units in.
        Op::ReceiptAccept(o) => (o.fee > 0).then_some(Count { amount: o.fee, field: 2 }),
        // ORDER_FILL (row 14): its `limit`, the most it pays, body field 4
        // (line 28100). market.rs:524-539 holds exactly
        // `limit` of the currency from W in the fill's escrow.
        Op::OrderFill(o) => Some(Count { amount: o.limit, field: 4 }),
        Op::OrderFill2(o, _) => Some(Count { amount: o.limit, field: 4 }),
        // CHANNEL_OPEN (row 15): its `amount`, body field 2, by the table's
        // CHANNEL_OPEN row and the paragraph after the table (the draft rules
        // lines 28101 and 28118-28146; the reference's ARMS
        // "CHANNEL_OPEN": (15, 2) and its count arm). A channel takes
        // `currencyAsset` alone and its body names no asset, so the count
        // is exact: the handler moves `amount` from W's address into the
        // Channel (ai_channels.rs:194-195).
        Op::ChannelOpen(o) => Some(Count { amount: o.amount, field: 2 }),
        // BRIDGE_LOCK (rule version 18, P61 1.26): its `amount`, body field
        // 2, by the table's BRIDGE_LOCK row (the draft rules line 28102 at
        // the reference; the reference's ARMS "BRIDGE_LOCK"). Its
        // handler refuses a line of another asset (0x3301), so the count
        // is exact and step 9 reads no line.
        Op::BridgeLock(o) => Some(Count { amount: o.amount, field: 2 }),
        // DELIVERY_JOB_FUND (rule version 18, P61 1.31): its `maxAmount`,
        // the most the job pays, body field 3, by the table's
        // DELIVERY_JOB_FUND row (the draft rules in
        // draft A). The fund moves exactly `maxAmount` of the currency
        // from W's address into the job's escrow.
        Op::DeliveryJobFund(o) => Some(Count { amount: o.max_amount, field: 3 }),
        // DECISION_EXPORT, DELIVERY_FEE_CLAIM and DELIVERY_JOB_SETTLE (rule
        // version 18, P61 1.31) are no payments, and count nothing
        // (the draft rules; holds.py's
        // NOT_PAYMENTS): an export moves no money but its fee, the outbox's
        // prepayment being work its fee pays (1.25); a claim moves a bounty
        // to the deliverer's address, its fee then reserved out of it; a
        // settle returns each job's escrow to its funder's address.
        Op::DecisionExport(_) | Op::DeliveryFeeClaim(_) | Op::DeliveryJobSettle(_) => None,
        // One that can debit W's currency and has no row in the table,
        // which fails closed, 0x0432 detail 0 (lines 28085-28088 at
        // draft A): a BUY ORDER_CREATE in the currency counts by the row
        // that opens BUY (lines 28110-28113), and no row does
        // yet: rule version 14's step 6 refuses it (0x010A).
        Op::OrderCreate(o) if o.side == crate::market_ops::side::BUY && o.pay_asset == rules.currency_asset => {
            return Err(Reject::new(codes::NOT_A_PAYMENT))
        }
        // The rest can't debit W's currency, which counts nothing
        // (lines 28077-28079), or pay only a creation fee to
        // FEE_POOL, a fee (lines 28073-28077).
        //
        // Row 12's create fees: ASSET_CREATE's and COLLECTION_CREATE's,
        // and WORK_CREATE's, the same fee to FEE_POOL (asset.rs:135-136,
        // nft.rs:296-303 from 312 and 422).
        Op::AssetCreate(_) | Op::CollectionCreate(_) | Op::WorkCreate(_) => None,
        // ASSET_MINT only credits (asset.rs:191). ASSET_BURN burns a created
        // asset alone (asset.rs:201), and the currency's Asset is NATIVE.
        Op::AssetMint(_) | Op::AssetBurn(_) => None,
        // CLASS_ADD, CREATOR_ACCEPT and NFT_MINT move no money: nft.rs
        // debits the currency only in a create fee (nft.rs:299-300).
        // NFT_TRANSFER and NFT_BURN move units, which this section doesn't
        // hold (lines 28148-28149).
        Op::ClassAdd(_) | Op::CreatorAccept(_) | Op::NftMint(_) | Op::NftTransfer(_) | Op::NftBurn(_) => None,
        // The validator seat and the model list write records alone
        // (validator_seat.rs:48-75, ai_models.rs:49-93).
        Op::ValidatorSeatSet(_) | Op::ModelRegister(_) | Op::ModelWithdraw(_) => None,
        // Row 13's Ethereum inputs write facts alone (eth/proof.rs:122,
        // 307).
        Op::ExternalCheckpointSubmit(_) | Op::ExternalInputSubmit(_) => None,
        // BRIDGE_BURN (rule version 18) "moves a bridged asset, not the
        // currency" (the draft rules).
        Op::BridgeBurn(_) => None,
        // BRIDGE_REFUND (rule version 18) returns a transfer's amount to its
        // holder: no payment, so it counts nothing and is never refused
        // 0x0432 (P61 "Delayed large payments" and the reference's
        // NOT_PAYMENTS).
        Op::BridgeRefund(_) => None,
        // Row 14: a SELL locks units (market.rs:199-201, 312-320), and a BUY
        // in another asset is another asset (lines 28148-28149 at
        // draft A); ORDER_CANCEL frees what its orders lock (market.rs:354,
        // 414).
        Op::OrderCreate(_) | Op::OrderCancel(_) => None,
        // Rule version 18's content changes move no money and no unit: a
        // renounce and a cancel write a power's ending, an offer and a
        // freeze the work's records, an acceptance a version
        // (content.rs in chain-exec's handlers).
        Op::PowerRenounce(_) | Op::ContentSet(_) | Op::PowerCancel(_) | Op::ContentAccept(_) => None,
        // Row 15: a shared account's proposals pay from the account's own
        // balance (proposal_actions.rs:1013, `transfer::move_funds`), and a
        // channel's claim and close pay out of the Channel
        // (ai_channels.rs:106-127).
        Op::ProposalCreate2(_) | Op::ProposalApprove3(_) | Op::ProposalExecute3(_) => None,
        // Row 19: the NETWORK forms move no money but their fees; NETWORK has
        // no balance, and MAIN_STAGE_SET only names a decision.
        Op::NetworkCreate(_) | Op::ProposalApprove2(_) | Op::ProposalExecute2(_) => None,
        Op::ChannelClaim(_) | Op::ChannelCloseCoop(_) => None,
        // "Founder-run champions: rule version 17": the three "only write
        // records: they move no money but their fees, and none has a create
        // fee", and "STORE_ROOT_SET is EVERYDAY: it moves no value and runs
        // each hour". holds.NOT_PAYMENTS lists them (the reference,
        // holds.py lines 182-191). `dailyOutCap`, CHAMPION_CREATE's body
        // field 3 and CHAMPION_UPDATE's field 4, is a daily limit, never a
        // count.
        Op::ChampionCreate(_) | Op::StoreRootSet(_) | Op::ChampionUpdate(_) => None,
        // Champion key creation (rule version 18, `champion_keys`):
        // CHAMPION_RELEASE writes one record and moves no money but its
        // fee. CHAMPION_LIST moves none either: "It moves no money, grants
        // nothing and changes no power".
        Op::ChampionList(_) | Op::ChampionRelease(_) => None,
        // Batch payments (row 18, `batch`): a batch of the currency counts
        // the sum of its outputs' amounts, body field 2 (the reference,
        // the draft rules; the reference's holds.py ARMS
        // "BATCH_TRANSFER" and its count arm). The handler moves exactly that
        // sum from W's address. A sum past u128 is step 6's refusal, 0x0109
        // naming field 2, which step 6 gives first; a batch of another asset
        // can't debit W's currency, and step 6 refuses it too.
        Op::BatchTransfer(o) if o.asset_id == rules.currency_asset => match o.sum() {
            Some(amount) => Some(Count { amount, field: 2 }),
            None => return Err(Reject::field(codes::FIELD_BOUND, 2, 0)),
        },
        Op::BatchTransfer(_) => None,
        // Messaging devices (rule version 18, `mls_devices`): no payments.
        // "MLS_DEVICE_SET writes a device record, which holds no deposit,
        // and MLS_DEVICE_REMOVE deletes one" (the draft rules line 28079 at
        // the reference; the reference's holds.NOT_PAYMENTS, holds.py
        // lines 192-204 there). Neither is refused 0x0432 for a wallet
        // with an EVERYDAY rule, and each still needs the signers its
        // class names.
        Op::MlsDeviceSet(_) | Op::MlsDeviceRemove(_) => None,
        // Private groups (P61 "Private groups", its bullet on delayed large
        // payments): "None of the six operations is a payment: each moves
        // no money but its own fee, and the payer's charges for the epoch
        // key's entries are fees too, paid to FEE_POOL within the day cap."
        // So none debits W's currency, a CREATE's or a PAYER_SET's day cap
        // included, which bounds fees alone, and none is refused 0x0432
        // for an EVERYDAY wallet.
        Op::PrivateGroupCreate(_)
        | Op::KeyEpochCommit(_)
        | Op::KeyEpochProposal(_)
        | Op::KeyEpochRepair(_)
        | Op::PrivateGroupRestart(_)
        | Op::PrivateGroupPayerSet(_) => None,
        // The decision export's DECISION_EXPORT_SET (rule version 18, P61
        // 1.28) is no payment, and counts nothing: it writes a decision's
        // export settings and nothing else (the draft rules, line 26941 at
        // the reference; holds.py's NOT_PAYMENTS).
        Op::DecisionExportSet(_) => None,
        // Contract wallets' approvals ("6529 Approvals v2 on Ethereum: rule
        // version 18"): APPROVAL_PROVE writes a record and is EVERYDAY
        // "since it moves no money but its fee". holds.NOT_PAYMENTS lists
        // it (the reference, holds.py lines 210-213).
        Op::ApprovalProve(_) => None,
        // Pools (rule version 19; P61 "Pools" and this section's table at
        // the reference, holds.py's ARMS). POOL_SWAP with the
        // currency in counts `amountIn`, body field 3, the most it can
        // take; another asset in is no payment.
        Op::PoolSwap(o) => (o.asset_in == rules.currency_asset).then_some(Count { amount: o.amount_in, field: 3 }),
        // POOL_CREATE with the currency as one asset counts that asset's
        // amount, body field 3 or 4; its create fee goes to FEE_POOL, a
        // fee.
        Op::PoolCreate(o) if o.asset_a == rules.currency_asset => Some(Count { amount: o.amount_a, field: 3 }),
        Op::PoolCreate(o) if o.asset_b == rules.currency_asset => Some(Count { amount: o.amount_b, field: 4 }),
        Op::PoolCreate(_) => None,
        // POOL_ADD_LIQUIDITY, by its Pool record (above).
        Op::PoolAddLiquidity(o) => match pool {
            None => return Err(Reject::new(codes::NOT_A_PAYMENT)),
            Some(Some((a, _))) if a == rules.currency_asset => Some(Count { amount: o.max_a, field: 2 }),
            Some(Some((_, b))) if b == rules.currency_asset => Some(Count { amount: o.max_b, field: 3 }),
            Some(_) => None,
        },
        // POOL_REMOVE_LIQUIDITY brings money in and counts nothing.
        Op::PoolRemoveLiquidity(_) => None,
        // A contract wallet's delegate (rule version 19, proposed,
        // `wallet_delegates`): the appointment and the renounce each write
        // the one record and move no money but their fees.
        Op::WalletDelegateSet(_) | Op::WalletDelegateRenounce(_) => None,
        // A new payment without a verified count cannot spend under a delayed policy.
        Op::Devnet(_) => return Err(Reject::new(codes::NOT_A_PAYMENT)),
    })
}

/// Whether `op` can debit W's currency, by the table (`count`): a payment,
/// or an operation that can and has no arm, which the table refuses. The
/// rule version 17 co-signing row's `debits_currency` calls it, so the two
/// sections read one table.
pub fn debits_currency(op: &Op, rules: &Rules) -> bool {
    !matches!(count(op, rules), Ok(None))
}

/// A tip's count, at its most: `tipPerRu` x `maxWork`, exact; `None` past
/// u128, which never fits a window. Its refusals name header field 15.
pub fn tip_count(h: &TxHeader) -> Option<u128> {
    h.tip_per_ru.checked_mul(u128::from(h.max_work))
}

// --------------------------------------------------------------- the window

/// A bucket's state: what was used and when (MoneySpend's `used` and
/// `atMs`, or its `safetyUsed` and `safetyAtMs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub used: u128,
    pub at_ms: u64,
}

impl Window {
    /// What is still used at `t`: 0 a day after `atMs`, else `used` less
    /// the refill `size` x (t - atMs) / 86,400,000, floored. Under 3.2's
    /// bounds the product stays below 2^128; past it the refill counts as
    /// none, which lets nothing more through.
    pub fn used_now(&self, size: u128, t: u64) -> u128 {
        let dt = t.saturating_sub(self.at_ms);
        if dt >= DAY_MS {
            return 0;
        }
        let refill = size.checked_mul(u128::from(dt)).map_or(0, |p| p / u128::from(DAY_MS));
        self.used.saturating_sub(refill)
    }

    /// Whether count `c` fits at `t`, compared exactly (c <= size -
    /// usedNow, never computed below zero), and the bucket after it.
    pub fn fits(&self, size: u128, t: u64, c: u128) -> Option<Window> {
        let used_now = self.used_now(size, t);
        let room = size.checked_sub(used_now)?;
        (c <= room).then_some(Window { used: used_now + c, at_ms: t })
    }
}

/// Q, the window's size: `holdWindowFactor` x `dailyLimit`, saturating
/// (3.2 and 1.29 keep it below 2^102).
pub fn window_size(daily_limit: u128, rules: &Rules) -> u128 {
    daily_limit.saturating_mul(u128::from(rules.hold_window_factor))
}

/// The safety-tip bucket's size: `dailyLimit` / 10, floored.
pub fn safety_size(daily_limit: u128) -> u128 {
    daily_limit / SAFETY_DIVISOR
}

/// Whether counts `a` and `b` fit together: their exact sum, `None` past
/// u128 (which fits nothing).
pub fn sum(a: u128, b: u128) -> Option<u128> {
    a.checked_add(b)
}

// ------------------------------------------------------ holdId and the stamp

/// `H("6529.HeldPayment.v1", bytes32 principal, bytes32 W, uint16 opType,
/// uint8 opVersion, bytes body)`: abi.encode with the body as its one
/// dynamic field.
pub fn hold_id(principal: &B32, wallet_word: &B32, op_type: u16, op_version: u16, body: &[u8]) -> B32 {
    Abi::tagged("6529.HeldPayment.v1")
        .bytes32(principal)
        .bytes32(wallet_word)
        .uint(op_type.into())
        .uint(op_version.into())
        .hash_with_bytes(body)
}

/// A rule with each MEMBER node's argument replaced by its member's uint8
/// kind and bytes32 id: uint16 its node count, then per node uint8 op,
/// uint8 its input count, its inputs, uint16 its argument's length and the
/// argument.
fn rule_bytes(wp: &WalletPolicy, nodes: &[PolicyNode], out: &mut Vec<u8>) {
    out.extend_from_slice(&(nodes.len() as u16).to_be_bytes());
    for n in nodes {
        let member = (n.op == node::MEMBER)
            .then(|| n.arg.first().and_then(|&k| wp.policy.members.get(usize::from(k))))
            .flatten();
        let arg: Vec<u8> = match member {
            Some(m) => std::iter::once(m.kind).chain(m.id).collect(),
            None => n.arg.clone(),
        };
        out.push(n.op);
        out.push(n.inputs.len() as u8);
        out.extend_from_slice(&n.inputs);
        out.extend_from_slice(&(arg.len() as u16).to_be_bytes());
        out.extend_from_slice(&arg);
    }
}

/// `money'` and `stop'` after their tag: W's MONEY rule and its STOP rule
/// (its POLICY rule without one), each with its members, an absent rule as
/// no nodes.
pub fn stamp_input(wp: &WalletPolicy) -> Vec<u8> {
    let mut out = tag("6529.HoldStamp.v1").to_vec();
    rule_bytes(wp, wp.rule(class::MONEY).unwrap_or(&[]), &mut out);
    rule_bytes(wp, wp.rule(wp.stop_class()).unwrap_or(&[]), &mut out);
    out
}

/// The stamp of W's holds: who can send them and who can cancel them.
pub fn stamp(wp: &WalletPolicy) -> B32 {
    keccak256(&stamp_input(wp))
}

/// `stop'`, the STOP rule (the POLICY rule without one) with its members.
pub fn stop_bytes(wp: &WalletPolicy) -> Vec<u8> {
    let mut out = Vec::new();
    rule_bytes(wp, wp.rule(wp.stop_class()).unwrap_or(&[]), &mut out);
    out
}

/// Whether a change from `old` to `new` changes who meets STOP: for a
/// wallet with an EVERYDAY rule it then waits `policyDelayMs` even when it
/// is stricter.
pub fn stop_changes(old: &WalletPolicy, new: &WalletPolicy) -> bool {
    stop_bytes(old) != stop_bytes(new)
}

/// Whether the section holds W at all: its policy has an EVERYDAY rule.
pub fn holds_wallet(wp: &WalletPolicy) -> bool {
    wp.rule(class::EVERYDAY).is_some()
}

// ------------------------------------------------------------------- prices

/// [L]: one keccak-256 permutation over 136 bytes.
pub const PERMUTATION_RU: u64 = 460;
/// PROFILE_REPLACE's compute: one record read and written.
pub const HOLD_COMPUTE_RU: u64 = 10_300;
/// QUEUE:HOLD_END from the system budget: HeldPayments present and 5,000
/// of compute, prepaid by its HOLD.
pub const HOLD_END_RU: u64 = 8_700;
pub const HOLD_END_COMPUTE_RU: u64 = 5_000;
/// The envelope's reads: a wallet at principal zero, and a wallet of p.
pub const ENVELOPE_ZERO_RU: u64 = 12_200;
pub const ENVELOPE_P_RU: u64 = 22_000;

/// keccak-256's permutations over n bytes: one per 136, and one more for
/// its padding.
pub const fn permutations(n: u64) -> u64 {
    n / 136 + 1
}

/// 1.9's limits: a rule of at most 32 nodes naming each member once, so at
/// most 16 MEMBER nodes of 37 bytes and 16 others of 4 + 16 inputs + 1.
pub const STAMP_RULE_MOST: u64 = 2 + 16 * 37 + 16 * (4 + 16 + 1);
pub const STAMP_INPUT_MOST: u64 = 32 + 2 * STAMP_RULE_MOST;
/// `stampWork` at its most, which a bound counts: 6,440.
pub const STAMP_WORK_MOST: u64 = PERMUTATION_RU * permutations(STAMP_INPUT_MOST);

/// `stampWork` at W's policy.
pub fn stamp_work(wp: &WalletPolicy) -> u64 {
    PERMUTATION_RU * permutations(stamp_input(wp).len() as u64)
}

/// `holdIdWork`: the 224-byte head and the body padded to 32.
pub const fn hold_id_work(body_len: u64) -> u64 {
    PERMUTATION_RU * permutations(224 + 32 * body_len.div_ceil(32))
}

/// The bound's state bytes: HeldPayments with four holds, MoneySpend, a
/// HOLD's queue item and its bucket, and PendingStarters with no starter
/// and per starter.
pub const HELD_PAYMENTS_STATE_BYTES: u64 = 394;
pub const MONEY_SPEND_STATE_BYTES: u64 = 150;
pub const HOLD_ITEM_STATE_BYTES: u64 = 260;
pub const PENDING_STARTERS_STATE_BYTES: u64 = 114;
pub const PENDING_STARTER_BYTES: u64 = 20;

/// PAYMENT_HOLD's opWork beyond the envelope's reads (5.4): HOLD reads
/// HeldPayments, the Queue and QueueBucket for HOLD_END and prepays it,
/// with its compute and holdIdWork, and from rule version 19 a held
/// POOL_ADD_LIQUIDITY's Pool record, which its count reads (`count_read`);
/// CANCEL reads HeldPayments with its compute. `stamp` is `stampWork`, W's
/// for the meter and at its most for the bound. The admission figure adds
/// the envelope's (`ENVELOPE_*_RU`).
pub fn hold_op_work(o: &PaymentHold, stamp: u64) -> u64 {
    match o.action {
        HOLD => {
            let reads = 3 + u64::from(o.op_type == crate::ops::code::POOL_ADD_LIQUIDITY);
            reads * COLD_PRESENT_READ + HOLD_COMPUTE_RU + HOLD_END_RU + stamp + hold_id_work(o.body.len() as u64)
        }
        _ => COLD_PRESENT_READ + HOLD_COMPUTE_RU + stamp,
    }
}

/// PAYMENT_HOLD's handler state bytes in the bound: HeldPayments at four
/// holds, and for HOLD its queue item; a CANCEL's deletion adds none.
pub fn hold_state_bytes(o: &PaymentHold) -> u64 {
    match o.action {
        HOLD => HELD_PAYMENTS_STATE_BYTES + HOLD_ITEM_STATE_BYTES,
        _ => 0,
    }
}

/// The PendingStarters a RECOVERY_START at opVersion 2 writes, in the
/// bound: 114 bytes and 20 for each starter its bitmask names, 134 for
/// one starter and 154 for two (the price table's RECOVERY_START row and
/// the records' sizes). Step 9 refuses a starter that isn't a member's
/// key, so each bit is one address written.
pub const fn pending_starters_bytes(starters: u16) -> u64 {
    PENDING_STARTERS_STATE_BYTES + PENDING_STARTER_BYTES * starters.count_ones() as u64
}

/// A payment of W under MONEY beyond its own work: MoneySpend and
/// HeldPayments read, the stamp and its holdId hashed.
pub fn payment_work(stamp: u64, body_len: u64) -> u64 {
    2 * COLD_PRESENT_READ + stamp + hold_id_work(body_len)
}

/// A payment's state bytes in the bound: MoneySpend and HeldPayments.
pub const PAYMENT_STATE_BYTES: u64 = MONEY_SPEND_STATE_BYTES + HELD_PAYMENTS_STATE_BYTES;

#[cfg(test)]
mod tests;
