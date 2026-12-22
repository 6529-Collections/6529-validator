//! Delayed large payments' stateless parts against the section's own
//! figures (P61, "Delayed large payments: rule version 17", the draft rules
//! lines 27970-28542, and its `vectors-holds.json`): the
//! window's edges, holdId and the stamp of the default wallet, the prices,
//! PAYMENT_HOLD's body, typeHash and step 6, its class, and the definition
//! that opens it. The default wallet is the passkeys vectors' (P everyday
//! passkey, B recovery code, R recovery contact).

use super::*;
use crate::hash::address_word;
use crate::header::{SigEntry, TxHeader};
use crate::ops::{BalanceTransfer, PolicyCancel, CANCEL_WEAKENING, RECIPIENT_ADDRESS};
use crate::rules::HOUR_MS;
use crate::schema::{registry, Reader, Ty};
use crate::versions::{self, FIRST_CHAIN};

const T0: u64 = 1_796_860_800_000;
/// Row 16, the row before rule version 17's, which opens the section: these
/// tests' rule set is its definition with `open`, as row 17's is.
const ROW_BEFORE: u32 = 16;
const X18: u128 = 1_000_000_000_000_000_000;

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The passkeys vectors' default wallet policy, from its CE bytes.
fn default_policy() -> WalletPolicy {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../vectors/spec/vectors-passkeys.json")).expect("the passkeys vectors");
    let bytes = unhex(v["policy"]["default"]["bytes"].as_str().unwrap());
    let value = registry().decode(&Ty::Struct("Policy2"), &mut Reader::new(&bytes)).expect("a Policy2");
    let wp = WalletPolicy::from_value(&value).expect("a wallet policy");
    assert_eq!(wp.encode().unwrap(), bytes, "it encodes back");
    wp
}

fn opened() -> Rules {
    let mut r = Rules::v1([7; 32]);
    let mut d = versions::definition(ROW_BEFORE).expect("row 16").clone();
    open(&mut d);
    r.define(&d);
    r
}

#[test]
fn the_window_at_its_edges() {
    let q = 1_000 * X18;
    let empty = Window::default();
    assert_eq!(empty.fits(q, T0, q), Some(Window { used: q, at_ms: T0 }), "emptyFull");
    assert_eq!(empty.fits(q, T0, q + 1), None, "emptyOver");
    let full = Window { used: q, at_ms: T0 };
    let half = T0 + 43_200_000;
    assert_eq!(full.used_now(q, half), 500 * X18);
    assert_eq!(full.fits(q, half, 500 * X18), Some(Window { used: q, at_ms: half }), "halfDayRefill");
    assert_eq!(full.fits(q, half, 500 * X18 + 1), None, "halfDayOver");
    let day = T0 + DAY_MS;
    assert_eq!(full.fits(q, day, q), Some(Window { used: q, at_ms: day }), "dayLater");
    // A count past u128, a tip's exact product: it never fits.
    let h = TxHeader { tip_per_ru: u128::MAX / 2, max_work: 3, ..TxHeader::default() };
    assert_eq!(tip_count(&h), None, "countPast2to128");
    let h = TxHeader { tip_per_ru: 3, max_work: 1_000_000, ..TxHeader::default() };
    assert_eq!(tip_count(&h), Some(3_000_000));
    // After a lower limit, usedNow can exceed Q: nothing fits, and Q -
    // usedNow is never computed below zero.
    let over = Window { used: 2 * q, at_ms: T0 };
    assert_eq!(over.fits(q, T0 + 1, 0), None);
    // 3.2 [16]: at 40, 40 x 2^96 x 86,399,999 is below 2^128.
    let most = u128::from(HOLD_WINDOW_FACTOR_MOST) * ((1u128 << 96) - 1);
    assert!(most.checked_mul(u128::from(DAY_MS - 1)).is_some());
    assert_eq!(sum(u128::MAX, 1), None);
}

#[test]
fn hold_id_and_the_stamp_of_the_default_wallet() {
    let wp = default_policy();
    let p = wp.policy.members[0].id;
    assert_eq!(
        hx(&hold_id(&ZERO32, &p, 0x0901, 1, &[1, 2, 3])),
        "048a288b2f67ac6bf35de248a1c18dd1a5a8bb25daf78459706a6256f9caa9ca"
    );
    assert_ne!(hold_id(&ZERO32, &p, 0x0901, 1, &[1, 2, 3]), hold_id(&ZERO32, &p, 0x0901, 1, &[1, 2, 4]));
    assert_eq!(stamp_input(&wp).len(), 239);
    assert_eq!(hx(&stamp(&wp)), "2409acfaa3287c4e1400b95d4861bffe560524a410637722d64122aae3a47533");
    assert_eq!(stamp_work(&wp), 920);
    assert_eq!((STAMP_INPUT_MOST, STAMP_WORK_MOST), (1_892, 6_440));
    // A lower limit keeps the stamp; a change of who meets STOP ends it.
    let lower = WalletPolicy { daily_limit: 50 * X18, ..wp.clone() };
    assert_eq!(stamp(&lower), stamp(&wp));
    assert!(!stop_changes(&wp, &lower));
    let mut no_contact = wp.clone();
    let stop = no_contact.policy.rule(no_contact.stop_class()).unwrap().nodes.to_vec();
    let at = |k: u8, of: Vec<u8>| PolicyNode::new(node::AT_LEAST, of, vec![k]);
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    no_contact.policy.set_rule(class::STOP, vec![m(0), m(1), at(2, vec![0, 1])]);
    assert_ne!(no_contact.policy.rule(class::STOP).unwrap().nodes, &stop[..]);
    assert_ne!(stamp(&no_contact), stamp(&wp));
    assert!(stop_changes(&wp, &no_contact));
    assert!(holds_wallet(&wp));
}

#[test]
fn the_prices() {
    let hold =
        |n: usize| PaymentHold { action: HOLD, op_type: 0x0901, op_version: 1, body: vec![0; n], hold_id: ZERO32 };
    let cancel = PaymentHold { action: CANCEL, ..PaymentHold::default() };
    assert_eq!(hold_id_work(3), 920);
    // The admission figures: 48,740 and holdIdWork, 32,640.
    assert_eq!(ENVELOPE_ZERO_RU + hold_op_work(&hold(3), STAMP_WORK_MOST), 49_660);
    assert_eq!(ENVELOPE_ZERO_RU + hold_op_work(&cancel, STAMP_WORK_MOST), 32_640);
    assert_eq!(ENVELOPE_ZERO_RU + hold_op_work(&hold(3), 0) - hold_id_work(3), 42_300);
    assert_eq!(ENVELOPE_P_RU - ENVELOPE_ZERO_RU, 9_800);
    // The bound's state: HeldPayments with four holds and the item.
    assert_eq!((hold_state_bytes(&hold(3)), hold_state_bytes(&cancel)), (394 + 260, 0));
    assert_eq!(PAYMENT_STATE_BYTES, 544);
    assert_eq!(payment_work(STAMP_WORK_MOST, 3) - hold_id_work(3), 13_840);
    let r = opened();
    let op = Op::PaymentHold(hold(3));
    assert_eq!(crate::work::admission_op_work(&op, &r), Some(49_660));
    assert_eq!(crate::work::admission_op_work(&Op::PaymentHold(cancel), &r), Some(32_640));
}

/// RECOVERY_START at opVersion 2 writes W's PendingStarters beside its
/// policy where the section is open, so the bound's handler bytes add 134
/// for one starter and 154 for two to the policy record's 4,120 (the price
/// table's RECOVERY_START row, "the bound adds PendingStarters' 114 + 20 x
/// starters bytes"), as row 17 does. Row 16, which doesn't open the
/// section, keeps 4,120.
#[test]
fn a_recoverys_bound_counts_its_pending_starters() {
    let open = opened();
    let mut last = Rules::v1([7; 32]);
    last.define(&versions::definition(ROW_BEFORE).expect("row 16").clone());
    let mut row17 = Rules::v1([7; 32]);
    row17.define(versions::definition(17).expect("row 17"));
    assert!(open.payments_held() && row17.payments_held() && !last.payments_held());
    let start =
        |starters: u16| Op::RecoveryStart2(crate::wallet_rules::RecoveryStart2 { policy: default_policy(), starters });
    for (starters, bytes) in [(1u16 << 1, 134), (1 << 1 | 1 << 2, 154)] {
        let op = start(starters);
        assert_eq!(crate::work::handler_bound_bytes_under(&op, &open), 4_120 + bytes, "starters {starters:#b}");
        assert_eq!(crate::work::handler_bound_bytes_under(&op, &row17), 4_120 + bytes, "row 17, {starters:#b}");
        assert_eq!(crate::work::handler_bound_bytes_under(&op, &last), 4_120, "starters {starters:#b}");
    }
}

#[test]
fn the_body_its_type_hash_and_step_6() {
    assert_eq!(
        hx(&registry().type_hash("PaymentHold")),
        "5fefca157f4eb4aa6af50a0a4cc557779703d2700911882a5bb87652fb4a57b7"
    );
    let r = opened();
    let h = TxHeader::default();
    let to = address_word(&[9; 20]);
    let pay = Op::BalanceTransfer(BalanceTransfer {
        asset_id: r.currency_asset,
        amount: 5_000 * X18,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: to,
        memo: ZERO32,
    });
    let tx = crate::envelope::SignedTx {
        network_id: [0; 32],
        header: h.clone(),
        op_type: pay.code(),
        op_version: pay.version(),
        body: pay.to_value(),
        signatures: vec![],
    };
    let body = tx.body_bytes().unwrap();
    assert_eq!(crate::envelope::decode_body_bytes(0x0901, 1, &body).unwrap(), pay.to_value());
    let hold = PaymentHold { action: HOLD, op_type: 0x0901, op_version: 1, body: body.clone(), hold_id: ZERO32 };
    assert_eq!(hold.held(), Some(pay.clone()));
    assert_eq!(PaymentHold::from_fields(&hold.fields()), Some(hold.clone()));
    assert_eq!(Op::PaymentHold(hold.clone()).check(&h, &r), Ok(()));
    let field = |f: u32| Err(Reject::field(codes::BAD_ENUM, f, 0));
    assert_eq!(check(&PaymentHold { action: 3, ..hold.clone() }, &h, &r), field(1));
    assert_eq!(check(&PaymentHold { hold_id: [1; 32], ..hold.clone() }, &h, &r), field(5));
    assert_eq!(check(&PaymentHold { op_version: 2, ..hold.clone() }, &h, &r), field(2));
    // The held body's own step 6, naming its own fields: a zero amount.
    let zero = Op::BalanceTransfer(BalanceTransfer {
        amount: 0,
        ..match &pay {
            Op::BalanceTransfer(t) => t.clone(),
            _ => unreachable!(),
        }
    });
    let zero_tx = crate::envelope::SignedTx { body: zero.to_value(), ..tx.clone() };
    let own = zero.check(&h, &r).unwrap_err();
    assert_eq!(check(&PaymentHold { body: zero_tx.body_bytes().unwrap(), ..hold.clone() }, &h, &r), Err(own));
    // Bytes that aren't the body: refused naming field 4.
    let mut trailing = body.clone();
    trailing.push(0);
    assert_eq!(check(&PaymentHold { body: trailing, ..hold.clone() }, &h, &r).map_err(|e| e.detail), Err(0x0004_0000));
    // CANCEL: zero type, version and body.
    let cancel = PaymentHold { action: CANCEL, ..PaymentHold::default() };
    assert_eq!(check(&cancel, &h, &r), Ok(()));
    assert_eq!(check(&PaymentHold { hold_id: [1; 32], ..cancel.clone() }, &h, &r), Ok(()));
    assert_eq!(check(&PaymentHold { op_type: 0x0901, ..cancel.clone() }, &h, &r), field(2));
    assert_eq!(check(&PaymentHold { op_version: 1, ..cancel.clone() }, &h, &r), field(3));
    assert_eq!(check(&PaymentHold { body: vec![0], ..cancel.clone() }, &h, &r), field(4));
    // A held PAYMENT_HOLD passes its own fields' rules, never its body's.
    let inner = Op::PaymentHold(PaymentHold { body: vec![0xff], ..hold.clone() });
    let inner_tx = crate::envelope::SignedTx {
        op_type: inner.code(),
        op_version: inner.version(),
        body: inner.to_value(),
        ..tx.clone()
    };
    let nested = PaymentHold { op_type: PAYMENT_HOLD, body: inner_tx.body_bytes().unwrap(), ..hold.clone() };
    assert_eq!(check(&nested, &h, &r), Ok(()));
    // A rule set that doesn't open the held operation: field 2.
    let mut closed = r.clone();
    closed.ops.retain(|&(c, _)| c != 0x0901);
    assert_eq!(check(&hold, &h, &closed), field(2));
}

#[test]
fn what_counts_on_the_rows_up_to_10() {
    let r = opened();
    let t = |asset: B32| {
        Op::BalanceTransfer(BalanceTransfer {
            asset_id: asset,
            amount: 5 * X18,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&[9; 20]),
            memo: ZERO32,
        })
    };
    assert_eq!(count(&t(r.currency_asset), &r), Ok(Some(Count { amount: 5 * X18, field: 2 })));
    assert_eq!(count(&t([0x0a; 32]), &r), Ok(None), "another asset");
    assert!(debits_currency(&t(r.currency_asset), &r));
    assert!(!debits_currency(&t([0x0a; 32]), &r));
    let stop = Op::PolicyCancel(PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: ZERO32 });
    assert_eq!(count(&stop, &r), Ok(None));
    assert!(!debits_currency(&Op::PaymentHold(PaymentHold::default()), &r));
}

#[test]
fn what_counts_on_row_11() {
    use crate::escrow::{EscrowCancel, EscrowCreate, EscrowFund, EscrowRefund, EscrowRelease};
    use crate::sponsor::{flags, FeeSponsorRevoke, FeeSponsorSet};
    let r = opened();
    let create = |asset_id| EscrowCreate { asset_id, initial_amount: 7 * X18, ..EscrowCreate::default() };
    let in_currency = Op::EscrowCreate(Box::new(create(r.currency_asset)));
    assert_eq!(count(&in_currency, &r), Ok(Some(Count { amount: 7 * X18, field: 4 })));
    let other = Op::EscrowCreate(Box::new(create([0x0a; 32])));
    assert_eq!(count(&other, &r), Ok(None), "another asset, which step 6 refuses");
    // A fund counts its amount: its handler refuses an escrow of another
    // asset, so step 9 reads no Escrow.
    let fund = Op::EscrowFund(EscrowFund { escrow_id: [1; 32], amount: 3 * X18 });
    assert_eq!(count(&fund, &r), Ok(Some(Count { amount: 3 * X18, field: 2 })));
    assert!(debits_currency(&fund, &r) && debits_currency(&in_currency, &r));
    // A sponsor's set counts its totalCap, the allowance's funding, with or
    // without tips.
    for f in [0, flags::COVERS_FAILURES, flags::COVERS_FAILURES | flags::ALLOWS_TIPS] {
        let set = FeeSponsorSet { total_cap: 9 * X18, flags: f, ..FeeSponsorSet::default() };
        let funding = Ok(Some(Count { amount: 9 * X18, field: 5 }));
        assert_eq!(count(&Op::FeeSponsorSet(Box::new(set)), &r), funding, "flags {f}");
    }
    // A release, refund or cancel pays from the escrow's holder, and a
    // revoke returns the allowance to W: none counts.
    let none = [
        ("release", Op::EscrowRelease(EscrowRelease::default())),
        ("refund", Op::EscrowRefund(EscrowRefund::default())),
        ("cancel", Op::EscrowCancel(EscrowCancel::default())),
        ("revoke", Op::FeeSponsorRevoke(FeeSponsorRevoke::default())),
    ];
    for (name, op) in &none {
        assert_eq!(count(op, &r), Ok(None), "{name}");
        assert!(!debits_currency(op, &r), "{name}");
    }
}

/// Rows 12 to 15 (P61 "What counts", the draft rules lines 28071-28153 at
/// draft A; the CHANNEL_OPEN row and the paragraph after the table, lines
/// 28101 and 28118-28146):
/// RECEIPT_ACCEPT with a fee, ORDER_FILL and CHANNEL_OPEN count by the
/// table; a BUY ORDER_CREATE in the currency can debit W's currency and has
/// no row, so the table refuses it, 0x0432 detail 0; every other operation
/// of those rows counts nothing.
#[test]
fn what_counts_on_rows_12_to_15() {
    use crate::ai_channels::{ChannelClaim, ChannelCloseCoop, ChannelOpen};
    use crate::ai_models::ModelWithdraw;
    use crate::asset_ops::{AssetBurn, AssetCreate, AssetMint};
    use crate::eth_ops::{ExternalCheckpointSubmit, ExternalInputSubmit};
    use crate::market_ops::{side, OrderCancel, OrderCreate, OrderFill};
    use crate::nft_ops::{CollectionCreate, CreatorAccept, NftBurn, NftMint, NftTransfer, ReceiptAccept};
    use crate::proposal_actions::{Action, ProposalApprove3, ProposalCreate2, ProposalExecute3, PAIR_TRANSFER};
    use crate::validator_seat::ValidatorSeatSet;
    let r = opened();
    // RECEIPT_ACCEPT with a fee counts it, body field 2; with none, nothing.
    let accept = |fee| Op::ReceiptAccept(ReceiptAccept { receipt_id: [1; 32], fee });
    assert_eq!(count(&accept(3 * X18), &r), Ok(Some(Count { amount: 3 * X18, field: 2 })));
    assert_eq!(count(&accept(0), &r), Ok(None), "no fee");
    // ORDER_FILL counts its limit, the most it pays, body field 4.
    let fill = Op::OrderFill(Box::new(OrderFill { quantity: 1, limit: 4 * X18, ..OrderFill::default() }));
    assert_eq!(count(&fill, &r), Ok(Some(Count { amount: 4 * X18, field: 4 })));
    assert!(debits_currency(&accept(3 * X18), &r) && debits_currency(&fill, &r));
    assert!(!debits_currency(&accept(0), &r));
    // CHANNEL_OPEN counts its amount, body field 2: a channel takes the
    // currency alone. The reference's figures, each from
    // `holds.count("CHANNEL_OPEN", body, currency, channels.RULE_VERSION)`:
    // coverage_vectors' amount 13, (13, 2); channel_open_vectors' amount
    // at CH_MAX_DEPOSIT, 10 x 10^18, (10 x 10^18, 2).
    let open = |amount| Op::ChannelOpen(ChannelOpen { amount, ..ChannelOpen::default() });
    for amount in [13, 2 * X18, 10 * X18] {
        assert_eq!(count(&open(amount), &r), Ok(Some(Count { amount, field: 2 })), "CHANNEL_OPEN of {amount}");
        assert!(debits_currency(&open(amount), &r));
    }
    // No row: a BUY in the currency, which no row opens.
    let refused = Err(Reject::new(codes::NOT_A_PAYMENT));
    let order = |side, pay_asset| {
        Op::OrderCreate(Box::new(OrderCreate {
            side,
            pay_asset,
            quantity: 1,
            unit_price: X18,
            ..OrderCreate::default()
        }))
    };
    let buy = order(side::BUY, r.currency_asset);
    assert_eq!(count(&buy, &r), refused, "a BUY in the currency");
    assert!(debits_currency(&buy, &r));
    // The rest count nothing: create fees, other assets and units, records
    // and facts, a shared account's money, and a channel's own.
    let transfer = BalanceTransfer {
        asset_id: r.currency_asset,
        amount: 5 * X18,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[9; 20]),
        memo: ZERO32,
    };
    let create = ProposalCreate2 {
        account: [2; 32],
        expires_at: 9,
        action: Action::Transfer(transfer.clone()),
        creator_indices: vec![],
    };
    let approve = ProposalApprove3 {
        proposal_id: [1; 32],
        account: [2; 32],
        action: Action::Transfer(transfer),
        expires_at: 9,
        act: 1,
    };
    let execute = ProposalExecute3 { proposal_id: [1; 32], op_type: PAIR_TRANSFER.0, op_version: PAIR_TRANSFER.1 };
    let none = [
        ("a SELL", order(side::SELL, r.currency_asset)),
        ("a BUY in another asset", order(side::BUY, [0x0a; 32])),
        ("ORDER_CANCEL", Op::OrderCancel(OrderCancel::default())),
        ("ASSET_CREATE", Op::AssetCreate(AssetCreate::default())),
        ("ASSET_MINT", Op::AssetMint(AssetMint { asset_id: [0x0a; 32], amount: X18, ..AssetMint::default() })),
        ("ASSET_BURN", Op::AssetBurn(AssetBurn { asset_id: [0x0a; 32], amount: X18 })),
        ("COLLECTION_CREATE", Op::CollectionCreate(CollectionCreate::default())),
        ("WORK_CREATE", Op::WorkCreate(Box::default())),
        ("CLASS_ADD", Op::ClassAdd(Box::default())),
        ("CREATOR_ACCEPT", Op::CreatorAccept(CreatorAccept::default())),
        ("NFT_MINT", Op::NftMint(NftMint::default())),
        ("NFT_TRANSFER", Op::NftTransfer(NftTransfer::default())),
        ("NFT_BURN", Op::NftBurn(NftBurn::default())),
        ("VALIDATOR_SEAT_SET", Op::ValidatorSeatSet(ValidatorSeatSet { account: address_word(&[9; 20]) })),
        ("MODEL_REGISTER", Op::ModelRegister(Box::default())),
        ("MODEL_WITHDRAW", Op::ModelWithdraw(ModelWithdraw::default())),
        ("EXTERNAL_CHECKPOINT_SUBMIT", Op::ExternalCheckpointSubmit(ExternalCheckpointSubmit::default())),
        ("EXTERNAL_INPUT_SUBMIT", Op::ExternalInputSubmit(ExternalInputSubmit::default())),
        ("PROPOSAL_CREATE 2", Op::ProposalCreate2(Box::new(create))),
        ("PROPOSAL_APPROVE 3", Op::ProposalApprove3(Box::new(approve))),
        ("PROPOSAL_EXECUTE 3", Op::ProposalExecute3(execute)),
        ("CHANNEL_CLAIM", Op::ChannelClaim(ChannelClaim::default())),
        ("CHANNEL_CLOSE_COOP", Op::ChannelCloseCoop(ChannelCloseCoop::default())),
    ];
    for (name, op) in &none {
        assert_eq!(count(op, &r), Ok(None), "{name}");
        assert!(!debits_currency(op, &r), "{name}");
    }
}

/// Founder-run champions' three ("Founder-run champions: rule version
/// 17"): no payment, by their section, so each counts nothing, whatever
/// its `dailyOutCap`, and `debits_currency` is false for each.
#[test]
fn the_champions_three_count_nothing() {
    use crate::champions::{ChampionCreate, ChampionUpdate, StoreRootSet, UPDATE_CAP, UPDATE_PAUSED};
    let r = opened();
    let create =
        ChampionCreate { champion: [2; 32], charter_hash: [3; 32], daily_out_cap: 50 * X18, consent: vec![0; 65] };
    let root = StoreRootSet { version: 1, cid: vec![1; 36], size_bytes: 1, ..StoreRootSet::default() };
    let update = |fields, daily_out_cap, paused| ChampionUpdate {
        champion: [2; 32],
        fields,
        daily_out_cap,
        paused,
        ..ChampionUpdate::default()
    };
    let cases = [
        ("CHAMPION_CREATE", Op::ChampionCreate(create)),
        ("STORE_ROOT_SET", Op::StoreRootSet(root)),
        ("CHAMPION_UPDATE of its cap", Op::ChampionUpdate(update(UPDATE_CAP, 20 * X18, 0))),
        ("CHAMPION_UPDATE, a pause", Op::ChampionUpdate(update(UPDATE_PAUSED, 0, 1))),
    ];
    for (name, op) in &cases {
        assert_eq!(count(op, &r), Ok(None), "{name}");
        assert!(!debits_currency(op, &r), "{name}");
    }
}

/// Rule version 18's content changes: a renounce, an offer or a freeze, a
/// cancel and an acceptance move no money and no unit, so each counts
/// nothing and none debits the currency.
#[test]
fn the_content_changes_count_nothing() {
    use crate::content_ops::{act, ContentAccept, ContentSet, PowerCancel, PowerRenounce};
    let r = crate::content::opened(opened());
    let cases = [
        ("POWER_RENOUNCE", Op::PowerRenounce(PowerRenounce { object_kind: 1, power: 4, ..PowerRenounce::default() })),
        ("CONTENT_SET, an offer", Op::ContentSet(ContentSet { act: act::OFFER, ..ContentSet::default() })),
        ("CONTENT_SET, a freeze", Op::ContentSet(ContentSet { act: act::FREEZE, ..ContentSet::default() })),
        ("POWER_CANCEL", Op::PowerCancel(PowerCancel { object_kind: 1, slot: 6, ..PowerCancel::default() })),
        ("CONTENT_ACCEPT", Op::ContentAccept(ContentAccept { class_index: 1, version: 2, ..ContentAccept::default() })),
    ];
    for (name, op) in &cases {
        assert_eq!(count(op, &r), Ok(None), "{name}");
        assert!(!debits_currency(op, &r), "{name}");
    }
}

/// Batch payments (row 18, "What counts", the draft rules
/// line 28099): a BATCH_TRANSFER of the currency counts the sum of its
/// outputs' amounts, body field 2, as the reference's holdCoverage row
/// (5, field 2) and its count arm give it; a batch of another asset counts
/// nothing; a sum past u128 is step 6's refusal, 0x0109 naming field 2.
#[test]
fn a_batch_of_the_currency_counts_its_sum() {
    use crate::batch::{BatchOutput, BatchTransfer};
    let r = crate::batch::opened(opened());
    let batch = |asset_id, amounts: &[u128]| {
        let outputs = amounts.iter().enumerate().map(|(i, &amount)| BatchOutput { to: [i as u8 + 1; 20], amount });
        Op::BatchTransfer(BatchTransfer { asset_id, outputs: outputs.collect() })
    };
    let cur = r.currency_asset;
    assert_eq!(count(&batch(cur, &[2, 3]), &r), Ok(Some(Count { amount: 5, field: 2 })));
    assert_eq!(count(&batch(cur, &[3 * X18]), &r), Ok(Some(Count { amount: 3 * X18, field: 2 })));
    assert!(debits_currency(&batch(cur, &[2, 3]), &r));
    assert_eq!(count(&batch([0x0a; 32], &[2, 3]), &r), Ok(None), "another asset");
    assert!(!debits_currency(&batch([0x0a; 32], &[2, 3]), &r));
    let past = batch(cur, &[1 << 127, 1 << 127]);
    assert_eq!(count(&past, &r), Err(Reject::field(codes::FIELD_BOUND, 2, 0)), "a sum past u128");
    assert!(debits_currency(&past, &r), "refused, so never counted as nothing");
}

/// Private groups' six (P61 "Private groups", its bullet on delayed large
/// payments): no payment, so each counts nothing and `debits_currency` is
/// false for each, whatever a CREATE's or a PAYER_SET's day cap: a group's
/// payer pays fees alone, to FEE_POOL. An EVERYDAY wallet's
/// KEY_EPOCH_COMMIT or KEY_EPOCH_REPAIR is never refused 0x0432.
#[test]
fn private_groups_count_nothing() {
    use crate::private_groups as pg;
    let r = opened();
    let create = pg::PrivateGroupCreate { day_cap: 50 * X18, pay_until_ms: T0, ..pg::PrivateGroupCreate::default() };
    let payer = pg::PrivateGroupPayerSet { g: [1; 32], day_cap: 20 * X18, pay_until_ms: T0 };
    let cases = [
        ("PRIVATE_GROUP_CREATE", Op::PrivateGroupCreate(create)),
        ("KEY_EPOCH_COMMIT", Op::KeyEpochCommit(Box::default())),
        ("KEY_EPOCH_PROPOSAL", Op::KeyEpochProposal(pg::KeyEpochProposal::default())),
        ("KEY_EPOCH_REPAIR", Op::KeyEpochRepair(pg::KeyEpochRepair::default())),
        ("PRIVATE_GROUP_RESTART", Op::PrivateGroupRestart(pg::PrivateGroupRestart::default())),
        ("PRIVATE_GROUP_PAYER_SET", Op::PrivateGroupPayerSet(payer)),
    ];
    for (name, op) in &cases {
        assert_eq!(count(op, &r), Ok(None), "{name}");
        assert!(!debits_currency(op, &r), "{name}");
    }
}

/// Messaging devices' two (rule version 18, `mls_devices`) are no
/// payments: "MLS_DEVICE_SET writes a device record, which holds no
/// deposit, and MLS_DEVICE_REMOVE deletes one. Under a rule
/// set with the window and the devices each counts nothing, so neither is
/// refused 0x0432 and `debits_currency` is false for each.
#[test]
fn the_messaging_devices_are_no_payments() {
    use crate::mls_devices::{self as md, MlsDeviceRemove, MlsDeviceSet};
    let r = md::opened(opened());
    assert!(r.devices() && r.payments_held());
    let set = MlsDeviceSet { suites: vec![1], expires_at: 9, ..MlsDeviceSet::default() };
    let cases = [
        ("MLS_DEVICE_SET", Op::MlsDeviceSet(set)),
        ("MLS_DEVICE_REMOVE", Op::MlsDeviceRemove(MlsDeviceRemove { key_id: [3; 32], expected_version: 1 })),
    ];
    for (name, op) in &cases {
        assert_eq!(count(op, &r), Ok(None), "{name}");
        assert!(!debits_currency(op, &r), "{name}");
    }
}

/// The bridge's three (rule version 18, P61 1.26), by the table and the
/// reference: BRIDGE_LOCK counts its `amount`, body field 2, whatever its
/// line (its handler refuses a line of another asset), and BRIDGE_BURN
/// moves a bridged asset, not the currency, and counts nothing (holds.py's
/// ARMS and NOT_PAYMENTS); BRIDGE_REFUND returns a
/// transfer's amount to its holder, no payment, so it counts nothing and
/// is never refused 0x0432 (P61 "Delayed large payments" and holds.py's
/// NOT_PAYMENTS).
#[test]
fn what_counts_on_row_18() {
    use crate::bridge_ops::{BridgeBurn, BridgeLock, BridgeRefund};
    let r = opened();
    for amount in [1, 7 * X18, u128::MAX] {
        let lock = Op::BridgeLock(BridgeLock { line_id: [3; 32], amount, recipient: [4; 32] });
        assert_eq!(count(&lock, &r), Ok(Some(Count { amount, field: 2 })), "BRIDGE_LOCK of {amount}");
        assert!(debits_currency(&lock, &r));
        let burn = Op::BridgeBurn(BridgeBurn { line_id: [3; 32], amount, recipient: [4; 32] });
        assert_eq!(count(&burn, &r), Ok(None), "BRIDGE_BURN of {amount}");
        assert!(!debits_currency(&burn, &r));
    }
    for n in [0, 1, u64::MAX] {
        let refund = Op::BridgeRefund(BridgeRefund { n });
        assert_eq!(count(&refund, &r), Ok(None), "BRIDGE_REFUND of transfer {n}");
        assert!(!debits_currency(&refund, &r));
    }
}

/// The decision export's and the delivery jobs' four (rule version 18, P61
/// 1.31), by the table (the draft rules, line 28103, and
/// :26941; holds.py's ARMS and NOT_PAYMENTS): DELIVERY_JOB_FUND
/// counts its `maxAmount`, body field 3, the most its escrow takes from W,
/// whatever `startAmount` is; DECISION_EXPORT, DELIVERY_FEE_CLAIM and
/// DELIVERY_JOB_SETTLE are no payments and count nothing, so none is
/// refused 0x0432; and 1.28's DECISION_EXPORT_SET is no payment either.
#[test]
fn what_counts_for_the_delivery_jobs() {
    use crate::delivery_ops::{DecisionExport, DeliveryFeeClaim, DeliveryJobFund, DeliveryJobSettle};
    let r = opened();
    for (start_amount, max_amount) in [(1, 1), (X18, 7 * X18), (1, crate::bridge::AMOUNT_MAX)] {
        let fund = Op::DeliveryJobFund(DeliveryJobFund { index: 4, start_amount, max_amount, rise_sec: 3_600 });
        assert_eq!(count(&fund, &r), Ok(Some(Count { amount: max_amount, field: 3 })), "a fund of {max_amount}");
        assert!(debits_currency(&fund, &r));
    }
    for op in [
        Op::DecisionExport(DecisionExport { decision_id: [5; 32], d: 9 }),
        Op::DeliveryFeeClaim(DeliveryFeeClaim { job_id: [6; 32] }),
        Op::DeliveryJobSettle(DeliveryJobSettle { job_id: [6; 32] }),
        Op::DecisionExportSet(crate::wave_ops::DecisionExportSet {
            wave_id: [1; 32],
            decision_id: [2; 32],
            expected_export_version: 0,
            export_line: [0x44; 20],
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        }),
    ] {
        assert_eq!(count(&op, &r), Ok(None), "0x{:04X}", op.code());
        assert!(!debits_currency(&op, &r), "0x{:04X}", op.code());
    }
}

/// Contract wallets' approvals' APPROVAL_PROVE ("6529 Approvals v2 on
/// Ethereum: rule version 18"): EVERYDAY under a wallet's own rules,
/// "since it moves no money but its fee", so no payment by its section,
/// as the spec's holdCoverage has it at rule version 18. It counts
/// nothing, so a wallet with an EVERYDAY rule is never refused it 0x0432,
/// and `debits_currency` is false for it.
#[test]
fn approval_prove_counts_nothing() {
    let r = opened();
    let op = Op::ApprovalProve(crate::approvals::ApprovalProve::default());
    assert_eq!(count(&op, &r), Ok(None));
    assert!(!debits_currency(&op, &r));
}

/// The pools' four (rule version 19, P61 "Pools"), by the section's table
/// (holds.py's ARMS and NOT_PAYMENTS): POOL_SWAP
/// with the currency in counts `amountIn`, body field 3, and another asset
/// in nothing; POOL_CREATE with the currency as assetA counts `amountA`,
/// field 3, as assetB `amountB`, field 4, and without it nothing;
/// POOL_ADD_LIQUIDITY counts by its Pool record, `maxA`, field 2, for a
/// pool whose assetA is the currency, `maxB`, field 3, for its assetB, and
/// nothing for another pool or none, while with no read the table fails
/// closed; POOL_REMOVE_LIQUIDITY brings money in and counts nothing. A HOLD
/// of a POOL_ADD_LIQUIDITY prices its Pool read, 3,700 more.
#[test]
fn what_counts_for_the_pools() {
    use crate::ops::code;
    use crate::pool_ops::{PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap};
    fn create(asset_a: B32, asset_b: B32) -> Op {
        Op::PoolCreate(PoolCreate { asset_a, asset_b, amount_a: 2 * X18, amount_b: 3 * X18, fee_bps: 30 })
    }
    let r = opened();
    let (cur, other) = (r.currency_asset, [0x0a; 32]);
    let swap = |asset_in| Op::PoolSwap(PoolSwap { pool_id: [9; 32], asset_in, amount_in: 7 * X18, min_out: 1 });
    assert_eq!(count(&swap(cur), &r), Ok(Some(Count { amount: 7 * X18, field: 3 })));
    assert!(debits_currency(&swap(cur), &r));
    assert_eq!(count(&swap(other), &r), Ok(None));
    assert!(!debits_currency(&swap(other), &r));
    assert_eq!(count(&create(cur, other), &r), Ok(Some(Count { amount: 2 * X18, field: 3 })));
    assert_eq!(count(&create(other, cur), &r), Ok(Some(Count { amount: 3 * X18, field: 4 })));
    assert_eq!(count(&create(other, [0x0b; 32]), &r), Ok(None));
    let body = PoolAddLiquidity { pool_id: [9; 32], max_a: 4 * X18, max_b: 5 * X18, min_shares: 1 };
    let add = Op::PoolAddLiquidity(body);
    assert_eq!(count_read(&add, &r, Some(Some((cur, other)))), Ok(Some(Count { amount: 4 * X18, field: 2 })));
    assert_eq!(count_read(&add, &r, Some(Some((other, cur)))), Ok(Some(Count { amount: 5 * X18, field: 3 })));
    assert_eq!(count_read(&add, &r, Some(Some((other, [0x0b; 32])))), Ok(None));
    assert_eq!(count_read(&add, &r, Some(None)), Ok(None));
    assert_eq!(count(&add, &r), Err(Reject::new(codes::NOT_A_PAYMENT)));
    assert!(debits_currency(&add, &r));
    let remove = Op::PoolRemoveLiquidity(PoolRemoveLiquidity { pool_id: [9; 32], shares: X18, min_a: 0, min_b: 0 });
    assert_eq!(count(&remove, &r), Ok(None));
    assert!(!debits_currency(&remove, &r));
    // A HOLD of each: the held POOL_ADD_LIQUIDITY's Pool read, 3,700 more.
    let held = |op_type| PaymentHold { action: HOLD, op_type, op_version: 1, body: vec![0; 100], hold_id: ZERO32 };
    let base = hold_op_work(&held(code::POOL_SWAP), 0);
    assert_eq!(hold_op_work(&held(code::POOL_ADD_LIQUIDITY), 0), base + COLD_PRESENT_READ);
    assert_eq!((hold_op_work(&held(code::POOL_CREATE), 0), COLD_PRESENT_READ), (base, 3_700));
}

/// The pools' payment arms at their worst under [16]'s floor at every
/// stateRuPerByte up to 51, as the section asks of each payment arm: each
/// type's least maxWork under the pools' preview with one signer, W's
/// record read at its most, a payment's row of the Prices table at its
/// body's length, and one more read, a POOL_ADD_LIQUIDITY's Pool record or
/// a currency swap's EverydaySpend. The largest, POOL_CREATE, is a small
/// part of the floor.
#[test]
fn the_pools_worst_payments_fit_the_floor() {
    use crate::pool_ops::{PoolAddLiquidity, PoolCreate, PoolSwap};
    let sig = [signer()];
    let ops = [
        Op::PoolCreate(PoolCreate::default()),
        Op::PoolAddLiquidity(PoolAddLiquidity::default()),
        Op::PoolSwap(PoolSwap::default()),
    ];
    for op in ops {
        let tx = crate::envelope::SignedTx {
            network_id: [0; 32],
            header: TxHeader::default(),
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let add = payment_work(STAMP_WORK_MOST, tx.body_bytes().unwrap().len() as u64) + COLD_PRESENT_READ;
        for s in 0..=51 {
            let r = Rules { state_ru_per_byte: s, ..Rules::pools_preview([7; 32]) };
            let least = crate::work::admission_bound(&op, &sig, &r, false).expect("a priced pools' operation");
            let w = least + crate::wallet_rules::WALLET_POLICY_READ_MAX + add + PAYMENT_STATE_BYTES * u64::from(s);
            assert!(w <= r.holds_min_max_tx_work() / 10, "0x{:04X}: {w} at stateRuPerByte {s}", op.code());
        }
    }
}

/// SUBMISSION_EDIT ("Submission edits: rule version 17"), which row 17
/// opens beside this section, pays no one: on row 17's own definition it
/// counts nothing, as `vectors_holds.py`'s case ("SUBMISSION_EDIT", {}, 17,
/// None, None) has it (line 241), and
/// `debits_currency` is false for it.
#[test]
fn a_submission_edit_counts_nothing_on_row_17() {
    let mut r = Rules::v1([7; 32]);
    r.define(versions::definition(17).expect("row 17"));
    assert!(r.runs(crate::ops::code::SUBMISSION_EDIT, 1) && r.runs(PAYMENT_HOLD, 1), "row 17 runs both");
    let edit = Op::SubmissionEdit(crate::wave_ops::SubmissionEdit::default());
    assert_eq!(count(&edit, &r), Ok(None));
    assert!(!debits_currency(&edit, &r));
}

/// CHANNEL_OPEN's arm at its worst under [16]'s floor at every
/// stateRuPerByte up to 51 (the section's coverage test; the bound of
/// `channelOpenWindow`). Its call there is
/// `channels.least_max_work(OP_OPEN, keyType 2, policy=True) + 2 x
/// holds.READ_RU + holds.stamp_work() + holds.hold_id_work(89) + (150 +
/// 394) x stateRuPerByte`: the channel's least maxWork with an Ed25519
/// voucher key and the wallet's own keyType 1 signature, W's record read
/// at its most, and a payment's row of the Prices table, 15,220 and 544
/// bytes; 197,860 at 0 and 276,043 at 51, against
/// `waves.max_tx_work_floor(17, s)`, [17]'s floor, 5,990,000 at 51; here
/// against [16]'s, 5,980,000, which is lower. A CHANNEL_OPEN takes
/// no co-signer and its entry 0 is W's own key, so it adds no Receivable
/// check.
#[test]
fn a_channel_opens_worst_fits_the_floor() {
    use crate::ai_channels::{ChannelOpen, KEY_ED25519};
    use crate::header::SigEntry;
    let open = Op::ChannelOpen(ChannelOpen { amount: 10 * X18, key_type: KEY_ED25519, ..ChannelOpen::default() });
    let tx = crate::envelope::SignedTx {
        network_id: [0; 32],
        header: TxHeader::default(),
        op_type: open.code(),
        op_version: open.version(),
        body: open.to_value(),
        signatures: vec![],
    };
    let body_len = tx.body_bytes().unwrap().len() as u64;
    assert_eq!(body_len, 89, "ChannelOpenBody's CE");
    let add = payment_work(STAMP_WORK_MOST, body_len);
    assert_eq!((add, PAYMENT_STATE_BYTES), (15_220, 544), "a payment of W under MONEY");
    let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let worst = |s: u32| {
        let r = Rules { state_ru_per_byte: s, ..opened() };
        let least = crate::work::ai_channels::least_max_work(&open, &sig, &r).expect("a priced CHANNEL_OPEN");
        (least + crate::wallet_rules::WALLET_POLICY_READ_MAX + add + PAYMENT_STATE_BYTES * u64::from(s), r)
    };
    assert_eq!((worst(0).0, worst(51).0), (197_860, 276_043));
    for s in 0..=51 {
        let (w, r) = worst(s);
        assert!(w <= r.holds_min_max_tx_work(), "{w} at stateRuPerByte {s}");
    }
    assert_eq!(worst(51).1.holds_min_max_tx_work(), 5_980_000);
}

/// Rule version 18's batch payment is an arm of this section too
/// (vectors-holds.json's BATCH_TRANSFER arm), and
/// its worst fits the floor at every stateRuPerByte up to 51. Its worst
/// is 3.2 [11]'s, 32 outputs (the draft rules): step 9's bound
/// with one keyType 1 signature, the passkey wallet's 93,240 and the
/// class's EverydaySpend read, 1,448,640 + 18,581 x stateRuPerByte.
/// Entry 0 is a member's passkey, not W's own key, so its Receivable check
/// adds a read, and a payment's row of the Prices table at the body's CE
/// maximum, 1,188 bytes, adds 18,900 and 544 bytes: 1,471,240 at 0 and
/// 2,446,615 at 51.
#[test]
fn a_batch_payments_worst_fits_the_floor() {
    use crate::batch::{BatchOutput, BatchTransfer, MAX_OUTPUTS};
    let base = crate::batch::opened(opened());
    let outputs = vec![BatchOutput { to: [0xFF; 20], amount: u128::MAX }; MAX_OUTPUTS as usize];
    let op = Op::BatchTransfer(BatchTransfer { asset_id: base.currency_asset, outputs });
    let tx = crate::envelope::SignedTx {
        network_id: [0; 32],
        header: TxHeader::default(),
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let body_len = tx.body_bytes().unwrap().len() as u64;
    assert_eq!(body_len, 1_188, "BatchTransferBody's CE at 32 outputs");
    let add = payment_work(STAMP_WORK_MOST, body_len);
    assert_eq!((add, PAYMENT_STATE_BYTES), (18_900, 544), "a payment of W under MONEY");
    let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let worst = |s: u32| {
        let r = Rules { state_ru_per_byte: s, ..base.clone() };
        let bound = crate::work::admission_bound(&op, &sig, &r, false).expect("a priced BATCH_TRANSFER");
        let list = bound + crate::rules::PASSKEY_POLICY_WALLET_WORK + r.prices().read();
        (list + crate::work::COLD_PRESENT_READ + add + PAYMENT_STATE_BYTES * u64::from(s), r)
    };
    assert_eq!((worst(0).0, worst(51).0), (1_471_240, 2_446_615));
    for s in 0..=51 {
        let (w, r) = worst(s);
        assert!(w <= r.holds_min_max_tx_work(), "{w} at stateRuPerByte {s}");
    }
}

#[test]
fn the_class_and_the_lanes() {
    use crate::wallet_rules::{wallet_op, WalletOp};
    let r = opened();
    let hold = Op::PaymentHold(PaymentHold { action: HOLD, ..PaymentHold::default() });
    let cancel = Op::PaymentHold(PaymentHold { action: CANCEL, ..PaymentHold::default() });
    assert_eq!(wallet_op(&hold, T0, &r.currency_asset), Some(WalletOp::Money));
    assert_eq!(wallet_op(&cancel, T0, &r.currency_asset), Some(WalletOp::Stop));
    assert!(crate::wallet_rules::is_hold_cancel(&cancel) && !crate::wallet_rules::is_hold_cancel(&hold));
}

#[test]
fn the_definition_that_opens_it() {
    // No row before rule version 17's opens it, and each such row's digest
    // is the one it has without this code: the flag is written only where
    // it is set.
    for v in 1..=ROW_BEFORE {
        let d = versions::definition(v).expect("a row");
        assert!(!d.payment_holds && !d.runs(PAYMENT_HOLD, 1), "rule version {v}");
        assert_eq!(Definition { payment_holds: false, ..d.clone() }.digest(), d.digest(), "rule version {v}");
        let mut opened = d.clone();
        open(&mut opened);
        assert_ne!(opened.digest(), d.digest(), "rule version {v}");
        let mut again = opened.clone();
        open(&mut again);
        assert_eq!(again, opened, "twice is once");
    }
    // Row 17 opens it, and the switch after the table keeps it (3.6).
    for v in ROW_BEFORE + 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = versions::definition(v).expect("a row");
        assert!(d.payment_holds && d.runs(PAYMENT_HOLD, 1), "rule version {v}");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(&again, d, "rule version {v}: opening it again changes nothing");
    }
    assert!(!Definition::later().payment_holds, "rule set L holds none");
    let r = opened();
    assert!(r.payments_held());
    assert!(!Rules::v1([7; 32]).payments_held());
    assert!(r.wallet_only_ops.contains(&PAYMENT_HOLD) && r.principal_zero_ops.contains(&PAYMENT_HOLD));
    // The flag without the operation, or the operation without the flag,
    // holds nothing.
    let mut flag_only = r.clone();
    flag_only.ops.retain(|&(c, _)| c != PAYMENT_HOLD);
    assert!(!flag_only.payments_held());
    let mut op_only = r.clone();
    op_only.payment_holds = false;
    assert!(!op_only.payments_held());
    // The keys: registered from row 17 on, the switch included, and by no
    // row before it, nor by rule set L.
    for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let held: Vec<u16> = crate::params::registered_keys(v).iter().copied().filter(|k| is_holds_key(*k)).collect();
        let want: &[u16] = if v > ROW_BEFORE { &KEYS_HOLDS } else { &[] };
        assert_eq!(held, want, "rule version {v}");
    }
    assert_eq!(versions::entry_params(17).unwrap()[..3], entry_params()[..], "row 17's entry sets them first");
    assert!(crate::params::registered_keys_l(1).iter().all(|k| !is_holds_key(*k)));
    assert!((0..=u16::MAX).filter(|k| is_holds_key(*k)).eq(KEYS_HOLDS));
    assert_eq!(
        entry_params(),
        vec![
            (0x0691, vec![0, 10]),
            (0x0692, 172_800_000u64.to_be_bytes().to_vec()),
            (0x0693, 604_800_000u64.to_be_bytes().to_vec())
        ]
    );
}

#[test]
fn the_keys_rules_of_3_2() {
    // Rule version 17's entry, as its row will set it, holds every rule.
    let r = opened();
    let all = |_: u16| true;
    let at_entry = Rules { max_tx_work: 6_000_000, state_ru_per_byte: 50, ..r.clone() };
    assert_eq!(at_entry.holds_key_faults(&all), Vec::<String>::new());
    // Not held: no rule reads them.
    let none = |_: u16| false;
    let broken = Rules { hold_window_factor: 0, hold_delay_ms: 0, hold_life_ms: 0, ..at_entry.clone() };
    assert!(broken.holds_key_faults(&none).is_empty());
    let why = |r: &Rules| r.holds_key_faults(&all);
    let window = "holdWindowFactor from 1 to 40, so the window's refill stays below 2^128 (delayed large payments)";
    let delay = "holdDelayMs from an hour to 30 days, and not below policyDelayMs (delayed large payments)";
    let life = "holdLifeMs from a day to 30 days (delayed large payments)";
    let floor = "maxTxWork at least the larger of 5,980,000 and 5,890,804 + 1,659 x stateRuPerByte, and stateRuPerByte at most 51 (delayed large payments)";
    assert_eq!(why(&Rules { hold_window_factor: 0, ..at_entry.clone() }), vec![window]);
    assert_eq!(why(&Rules { hold_window_factor: 41, ..at_entry.clone() }), vec![window]);
    assert!(why(&Rules { hold_window_factor: 40, ..at_entry.clone() }).is_empty());
    assert_eq!(why(&Rules { hold_delay_ms: HOUR_MS - 1, ..at_entry.clone() }), vec![delay]);
    assert_eq!(why(&Rules { hold_delay_ms: 30 * DAY_MS + 1, ..at_entry.clone() }), vec![delay]);
    // Never sooner than a change of the limit.
    let p = at_entry.policy_delay_ms;
    assert_eq!(why(&Rules { hold_delay_ms: p - 1, ..at_entry.clone() }), vec![delay]);
    assert!(why(&Rules { hold_delay_ms: p, ..at_entry.clone() }).is_empty());
    assert_eq!(why(&Rules { hold_life_ms: DAY_MS - 1, ..at_entry.clone() }), vec![life]);
    assert_eq!(why(&Rules { hold_life_ms: 30 * DAY_MS + 1, ..at_entry.clone() }), vec![life]);
    // The floor: 5,980,000 at 50 and 51; stateRuPerByte at most 51.
    assert_eq!(why(&Rules { max_tx_work: 5_979_999, ..at_entry.clone() }), vec![floor]);
    assert!(why(&Rules { max_tx_work: 5_980_000, ..at_entry.clone() }).is_empty());
    assert!(why(&Rules { max_tx_work: 5_980_000, state_ru_per_byte: 51, ..at_entry.clone() }).is_empty());
    assert_eq!(why(&Rules { state_ru_per_byte: 52, ..at_entry.clone() }), vec![floor]);
    assert_eq!(Rules { state_ru_per_byte: 50, ..at_entry.clone() }.holds_min_max_tx_work(), 5_980_000);
    assert_eq!(5_890_804 + 1_659 * 50, 5_973_754);
    assert_eq!(5_890_804 + 1_659 * 51, 5_975_413);
}

/// The guard on who opens the section: row 17's define is the one place
/// versions.rs's table calls `open` (its tests left out), so no row before
/// rule version 17 names it.
#[test]
fn no_row_before_17_opens_it() {
    let source = include_str!("../versions.rs");
    let table = source.split("#[cfg(test)]").next().unwrap_or(source);
    let calls = table.matches("holds::open(").count();
    assert_eq!(calls, usize::from(FIRST_CHAIN.len() >= 17), "a row before rule version 17 opens it");
}

/// One secp256k1 signer, role 0: the signature list the bounds below read.
fn signer() -> SigEntry {
    SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }
}

/// A wallet of p's PAYMENT_HOLD counts its envelope in step 9's bound,
/// 22,000 over principal zero's 12,200 (P61, delayed large payments,
/// the draft rules): HOLD's bound at
/// p is principal zero's and 9,800, and so is CANCEL's (lines 28414-28415
/// at draft A), with and without an AccountPolicy. This reads a draft's
/// form (`work::admission_bound_for`); the next test and the one after it
/// hold step 9's form to the same principal's part.
#[test]
fn a_wallet_of_ps_hold_and_cancel_count_9800_more() {
    use crate::work::{admission_bound_for, Stored};
    let r = opened();
    let stored = Stored::most(&r);
    let sigs = [signer()];
    assert_eq!(ENVELOPE_P_RU - ENVELOPE_ZERO_RU, 9_800);
    // The bound reads a HOLD's body by its length alone.
    let hold = PaymentHold {
        action: HOLD,
        op_type: crate::ops::code::BALANCE_TRANSFER,
        op_version: 1,
        body: vec![0; 100],
        hold_id: ZERO32,
    };
    let cancel = PaymentHold { action: CANCEL, ..PaymentHold::default() };
    for (o, what) in [(hold, "HOLD"), (cancel, "CANCEL")] {
        let op = Op::PaymentHold(o);
        for has_policy in [false, true] {
            let at = |zero| admission_bound_for(&op, zero, &sigs, &r, has_policy, &stored).expect("a bound");
            assert_eq!(at(false) - at(true), ENVELOPE_P_RU - ENVELOPE_ZERO_RU, "{what}, policy {has_policy}");
        }
    }
}

/// IDENTITY_MERGE_STEP with principal zero counts the address's envelope
/// in place of a wallet of p's through step 9's form too
/// (`work::admission_bound_for_header`): the header's bound
/// (`work::admission_bound_by`) less `merges::step_principal_extra`, 9,800
/// at rule version 6's prices, which rule version 17 keeps (P61, identity
/// merges: 33,600 in place of 43,400). At a wallet of p it is the header's
/// bound unchanged.
#[test]
fn a_merge_step_at_principal_zero_counts_9800_less_through_the_header() {
    use crate::work::{admission_bound_by, admission_bound_for_header, Stored};
    let r = opened();
    let stored = Stored::most(&r);
    let sigs = [signer()];
    let step = Op::IdentityMergeStep(crate::merges::IdentityMergeStep { into: [1; 32], max_units: 4 });
    let extra = crate::merges::step_principal_extra(r.prices());
    assert_eq!(extra, 9_800);
    for has_policy in [false, true] {
        for (principal, less) in [(ZERO32, extra), ([7; 32], 0)] {
            let h = TxHeader { rule_version: 17, principal, ..TxHeader::default() };
            let plain = admission_bound_by(&step, &sigs, &r, has_policy, &stored, Some(&h)).expect("a bound");
            let step_9 = admission_bound_for_header(&step, &sigs, &r, has_policy, &stored, &h).expect("a bound");
            let zero = principal == ZERO32;
            assert_eq!(plain - step_9, less, "principal zero {zero}, policy {has_policy}");
        }
    }
}

/// Step 9's bound and a draft's agree: for every (opType, opVersion) rule
/// version 17's definition runs but BALANCE_TRANSFER, step 9's form
/// (`work::admission_bound_for_header`) and a draft's
/// (`work::admission_bound_for`) give the same bound, at principal zero and
/// at a wallet of p, with and without an AccountPolicy.
///
/// BALANCE_TRANSFER is held to the two arms of `work::admission_bound_by`,
/// with and without an AccountPolicy. A draft has no header, so it counts a
/// credit that may be held. With a header that is held, principal zero
/// signed at heldFromRuleVersion or above, step 9 counts the same and the
/// bounds are equal. A header that is never held is an identity's, or
/// principal zero's signed below heldFromRuleVersion: step 9 counts
/// BALANCE_TRANSFER's opWork and a fresh recipient's 564 bytes, and a
/// draft is over it by exactly the held arm's opWork and handler bytes at
/// stateRuPerByte less those, which the test computes. That holds for the
/// currency's transfer. The zero body's assetId, zero, is a created
/// asset's under this definition, whose credit is never held, so its
/// bounds are equal at all three headers. heldFromRuleVersion is a key,
/// outside the definition, and `Rules::v1` leaves it 0, which no header is
/// below; the test takes it from the first chain's entries
/// (`versions::entry_params`): row 11's sets it to 11 (P61 1.35).
///
/// The pairs are the definition's own list (`Definition::ops`), each with
/// every zero body of it: its primary type's `<Name>Body` with every field
/// zero, one per case of a variant body, and one per listed pair of a
/// proposal action's variant form, as `wallet_rules`' tests build them.
/// PROPOSAL_EXECUTE at opVersion 3 has one per listed pair too, its
/// `opType` and `opVersion` set: a pair the row doesn't list, as the zero
/// body's (0, 0), fails step 6 with 0x2215 naming field 2, and no bound
/// prices it (the draft rules). A
/// pair with no schema, no typed body or a body that types as another pair
/// fails, as does a bound of `None`; every pair is compared or is the
/// transfer, so none is left out unnamed. The counts and the difference
/// are printed.
#[test]
fn step_9s_bound_and_a_drafts_agree_on_every_operation() {
    use crate::proposal_actions as pa;
    use crate::work::{
        admission_bound_for, admission_bound_for_header, admission_op_work_stored, base_op_work_in,
        handler_bound_bytes_under, Stored, TRANSFER_HANDLER_STATE_BYTES,
    };
    fn zero_of(p: &str) -> Option<Value> {
        let body = format!("{p}Body");
        let name = registry().struct_names().find(|n| *n == body)?;
        Some(registry().zero(&Ty::Struct(name)))
    }
    let mut d = versions::definition(ROW_BEFORE).expect("row 16").clone();
    open(&mut d);
    let mut r = Rules::v1([7; 32]);
    r.define(&d);
    // heldFromRuleVersion as the first chain's entries set it: the last
    // entry that sets it.
    let mut held_from = None;
    for v in 2..=FIRST_CHAIN.len() as u32 {
        for (k, value) in versions::entry_params(v).unwrap_or_default() {
            if k == crate::params::HELD_FROM_RULE_VERSION {
                held_from = <[u8; 4]>::try_from(value).ok().map(u32::from_be_bytes);
            }
        }
    }
    assert_eq!(held_from, Some(11), "heldFromRuleVersion, row 11's entry's");
    r.held_from_rule_version = held_from.unwrap_or_default();
    let rv = 17;
    let stored = Stored::most(&r);
    let sigs = [signer()];
    let (mut problems, mut mismatches) = (Vec::<String>::new(), Vec::<String>::new());
    let (mut compared, mut transfers) = (0usize, Vec::<Op>::new());
    for &(c, ver) in &d.ops {
        let values: Vec<Option<Value>> = match registry().variant_cases(c, ver) {
            Some(cases) => {
                cases.iter().map(|&(k, p)| Some(Value::Struct(vec![Value::Uint(k.into()), zero_of(p)?]))).collect()
            }
            None if pa::is_variant_form(c, ver) => pa::PAIRS
                .iter()
                .map(|&(pair, _)| {
                    let Value::Struct(mut f) = zero_of(pa::variant_primary(c, ver, pair)?)? else { return None };
                    (f[2], f[3]) = (Value::Uint(pair.0.into()), Value::Uint(pair.1.into()));
                    Some(Value::Struct(f))
                })
                .collect(),
            None if (c, ver) == (crate::ops::code::PROPOSAL_EXECUTE, pa::EXECUTE_VERSION) => pa::PAIRS
                .iter()
                .map(|&(pair, _)| {
                    let Value::Struct(mut f) = zero_of(registry().primary_type(c, ver)?)? else { return None };
                    (f[1], f[2]) = (Value::Uint(pair.0.into()), Value::Uint(pair.1.into()));
                    Some(Value::Struct(f))
                })
                .collect(),
            None => vec![registry().primary_type(c, ver).and_then(zero_of)],
        };
        if values.is_empty() {
            problems.push(format!("0x{c:04X} v{ver}: no body"));
        }
        let mut ops = Vec::new();
        for v in &values {
            match v.as_ref().and_then(|v| Op::from_value(c, v)) {
                Some(op) if (op.code(), op.version()) == (c, ver) => ops.push(op),
                Some(op) => {
                    problems.push(format!("0x{c:04X} v{ver}: a body types as 0x{:04X} v{}", op.code(), op.version()))
                }
                None => problems.push(format!("0x{c:04X} v{ver}: no schema or no typed body")),
            }
        }
        if ops.is_empty() || ops.len() < values.len() {
            continue;
        }
        if ops.iter().any(|op| matches!(op, Op::BalanceTransfer(_))) {
            transfers.extend(ops);
            continue;
        }
        compared += 1;
        for op in &ops {
            for principal in [ZERO32, [7; 32]] {
                let h = TxHeader { rule_version: rv, principal, ..TxHeader::default() };
                let at = if principal == ZERO32 { "principal zero" } else { "a wallet of p" };
                for has_policy in [false, true] {
                    let step_9 = admission_bound_for_header(op, &sigs, &r, has_policy, &stored, &h);
                    let draft = admission_bound_for(op, principal == ZERO32, &sigs, &r, has_policy, &stored);
                    if step_9.is_none() || step_9 != draft {
                        mismatches.push(format!(
                            "0x{c:04X} v{ver} at {at}, policy {has_policy}: step 9 {step_9:?}, a draft {draft:?}"
                        ));
                    }
                }
            }
        }
    }
    // BALANCE_TRANSFER: its zero body and the currency's transfer, at a
    // header that is held, an identity's, and principal zero's signed below
    // heldFromRuleVersion.
    let (never_held, at_headers) = if let [Op::BalanceTransfer(o)] = transfers.as_slice() {
        let zero_body = Op::BalanceTransfer(o.clone());
        let currency = Op::BalanceTransfer(BalanceTransfer { asset_id: r.currency_asset, ..o.clone() });
        let created = |op: &Op| crate::work::asset::created_transfer(op, &r);
        if !created(&zero_body) || created(&currency) {
            problems.push("BALANCE_TRANSFER: the zero body a created asset's, the currency's not".to_string());
        }
        // The two arms' difference: the held arm's opWork and handler bytes
        // over BALANCE_TRANSFER's opWork and a fresh recipient's 564 bytes.
        // A policy adds nothing to a transfer's opWork in the held arm
        // (`work::held_admission` returns before the policy's part).
        let held_work = admission_op_work_stored(&currency, &r, &stored).expect("the held arm's opWork");
        let base_work = base_op_work_in(crate::ops::code::BALANCE_TRANSFER, &r).expect("the transfer's opWork");
        let held_bytes = handler_bound_bytes_under(&currency, &r);
        assert!(held_work > base_work && held_bytes > TRANSFER_HANDLER_STATE_BYTES, "the held arm counts more");
        let state = u64::from(r.state_ru_per_byte);
        let extra = (held_work - base_work) + (held_bytes - TRANSFER_HANDLER_STATE_BYTES) * state;
        let headers = [
            (ZERO32, rv, "held", 0),
            ([7; 32], rv, "an identity's", extra),
            (ZERO32, r.held_from_rule_version - 1, "below heldFromRuleVersion", extra),
        ];
        for (principal, rule_version, at, gap) in headers {
            let h = TxHeader { rule_version, principal, ..TxHeader::default() };
            for has_policy in [false, true] {
                for (op, what, less) in [(&zero_body, "the zero body", 0), (&currency, "the currency's", gap)] {
                    let step_9 = admission_bound_for_header(op, &sigs, &r, has_policy, &stored, &h);
                    let draft = admission_bound_for(op, principal == ZERO32, &sigs, &r, has_policy, &stored);
                    if draft.zip(step_9).and_then(|(a, b)| a.checked_sub(b)) != Some(less) {
                        mismatches.push(format!(
                            "transfer, {what}, {at}, policy {has_policy}: step 9 {step_9:?}, a draft {draft:?}"
                        ));
                    }
                }
            }
        }
        (extra, headers.len())
    } else {
        problems.push(format!("{} BALANCE_TRANSFER bodies, one wanted", transfers.len()));
        (0, 0)
    };
    let pairs = d.ops.len();
    println!("drift guard: {pairs} pairs at rule version {rv}: {compared} compared equal, BALANCE_TRANSFER below");
    let zero_line = format!("the zero body equal at {at_headers} headers");
    let currency_line = format!("the currency's equal held, a draft over step 9 by {never_held} never held");
    println!("drift guard: BALANCE_TRANSFER: {zero_line}; {currency_line}");
    assert_eq!(problems, Vec::<String>::new());
    assert_eq!(mismatches, Vec::<String>::new());
    assert_eq!(compared + 1, pairs, "every pair compared, or BALANCE_TRANSFER");
    assert!(compared > 0 && never_held > 0);
}
