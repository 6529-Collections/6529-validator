use super::*;
use crate::header::{SigEntry, ROLE_COSIGNER, ROLE_SIGNER};
use crate::rules::{Rules, PTDH_MIN_MAX_TX_WORK};

/// The section's figures, at the table escrow's row keeps (rule version
/// 7's, `PriceTable::W1`).
#[test]
fn the_sections_prices() {
    let r = Rules::row7_preview([0; 32]);
    let p = r.prices();
    let (read, absent, c) = (p.read(), p.absent(), credit(p));
    let envelope = 5 * read + 3 * absent;
    assert_eq!(envelope, 25_700, "rule version 7's wallet envelope");
    assert_eq!(c, 3 * read, "7.5's credit: a Balance, an IdToNumber, a NumberCounter");
    // compute 18,200 for the create, less a queue item's 5,000 for the rest.
    let (create_compute, item_compute) = (18_200, 5_000);
    assert_eq!(CREATE, envelope + 4 * read + absent + create_compute);
    assert_eq!(FUND, envelope + 3 * read + create_compute - item_compute);
    assert_eq!(END_START, envelope + 2 * read + create_compute - item_compute);
    let admission_of = |op: Op| admission(&op, p, 7).unwrap();
    let id = [7; 32];
    assert_eq!(admission_of(Op::EscrowRelease(crate::escrow::EscrowRelease { escrow_id: id })), 357_100);
    assert_eq!(admission_of(Op::EscrowRefund(crate::escrow::EscrowRefund { escrow_id: id })), 64_800);
    assert_eq!(admission_of(Op::EscrowCancel(crate::escrow::EscrowCancel { escrow_id: id })), 57_400);
    assert_eq!(admission_of(Op::EscrowFund(crate::escrow::EscrowFund { escrow_id: id, amount: 1 })), FUND);
    // A prize's create adds what its items take of the system budget; a
    // CONTROLLED one is flat.
    let create = |template| Op::EscrowCreate(Box::new(crate::escrow::EscrowCreate { template, ..Default::default() }));
    assert_eq!(admission_of(create(crate::escrow::template::CONTROLLED)), CREATE);
    assert_eq!(admission_of(create(crate::escrow::template::DECISION_PRIZE)), 2_646_700);
    assert_eq!(prize_items(7), 2_585_600, "eight runs at class 2's price");
    assert_eq!(prize_items(9), 10 * 323_200, "3.2's bound");
    assert_eq!(
        (CREATE_STATE_BYTES, FUND_STATE_BYTES, RELEASE_STATE_BYTES, REFUND_STATE_BYTES),
        (1_354, 151, 7_812, 564)
    );
    assert_eq!(END_CLASS_1, item_compute + 2 * read + c);
    assert_eq!(END_CLASS_2, item_compute + 3 * read + MAX_WINNERS * (2 * read + c) + c);
    assert_eq!(
        (end_price(&[1]), end_price(&[2]), end_price(&[]), end_price(&[3])),
        (Some(END_CLASS_1), Some(END_CLASS_2), None, None)
    );
    // The least maxWork with no policy, at sigWork 90,000 and
    // stateRuPerByte 50.
    let least = |op: u64, bytes: u64| op + 90_000 + (236 + bytes) * 50;
    assert_eq!(least(CREATE, CREATE_STATE_BYTES), 230_600);
    assert_eq!(least(CREATE + prize_items(7), CREATE_STATE_BYTES), 2_816_200, "a prize's create");
    // At 3.2's cap of 9 retries with one signature, 3,462,600; signed by
    // 16 passkeys, `the_cap_keeps_a_16_passkey_prize_create_within_the_floor`.
    assert_eq!(least(CREATE + prize_items(9), CREATE_STATE_BYTES), 3_462_600);
    assert!(least(CREATE + prize_items(9), CREATE_STATE_BYTES) <= PTDH_MIN_MAX_TX_WORK);
    assert_eq!(least(FUND, FUND_STATE_BYTES), 159_350);
    assert_eq!(least(357_100, RELEASE_STATE_BYTES), 849_500);
    assert_eq!(least(64_800, REFUND_STATE_BYTES), 194_800);
    assert_eq!(least(57_400, REFUND_STATE_BYTES), 187_400);
    // BALANCE_TRANSFER's 564 bytes of a first credit (5.4).
    assert_eq!(REFUND_STATE_BYTES, crate::work::TRANSFER_HANDLER_STATE_BYTES);
    assert_eq!(RECORD_151, crate::held_money::FIRST_HELD_RECORD_STATE_BYTES);
}

/// 3.2's cap of 9 retries (P61 "Escrow: rule version 11"): a prize's
/// ESCROW_CREATE in the currency, signed by 16 passkeys (role 0 and 15
/// co-signers) of a wallet W, stays within the maxTxWork floor the pTDH row
/// keeps at 9 retries and passes it at 10, whatever policies are in force
/// and whether a sponsor pays. The figure is step 9's least maxWork as
/// chain-exec composes it (`tx::run_bounded`'s `least`), over the table's
/// row 10, the row escrow's opens over:
///
/// - chain-tx's bound (`least_of`'s `work::admission_bound_by`): the
///   prize's admission opWork, the co-signers' reads, 16 passkey sigWorks,
///   the envelope's and the create's new state, and, when the header's
///   principal holds an AccountPolicy, its read at the most;
/// - a sponsored transaction's part (`fees::sponsor::bound`): sponsorWork,
///   and sponsorState at stateRuPerByte;
/// - W's part (`run_bounded`'s `wallet_bound`), when W has a record in
///   force (`wallet::of_tx`), else nothing: W's AccountPolicy read at the
///   most (`WALLET_POLICY_READ_MAX`), and W's class reads at the read price
///   (`wallet::class_reads`): one EverydaySpend, since a create in the
///   currency is a payment (`wallet_op_in`), and no Escrow (`escrow_read`).
///
/// chain-exec's composition reads state, so it can't be called from here;
/// it is rebuilt from the same chain-tx parts it adds.
#[test]
fn the_cap_keeps_a_16_passkey_prize_create_within_the_floor() {
    use crate::wallet_rules::{escrow_read, wallet_op_in, EscrowRead, WalletOp, WALLET_POLICY_READ_MAX};
    use crate::work::sponsor::{sponsor_state, sponsor_work};
    let mut r = Rules::row9_preview([0; 32]);
    r.version = 10;
    r.define(crate::versions::definition(10).expect("row 10"));
    if let Some(p) = crate::versions::entry_params(10) {
        r.apply_params(&p).expect("row 10's entry");
    }
    assert!(r.ptdh(), "row 10, the pTDH row");
    let r = crate::escrow::opened(r, true);
    let entry = |role| SigEntry { role, key_type: crate::passkeys::KEY_TYPE_WEBAUTHN, sig: vec![], proof: vec![] };
    let cosigners = std::iter::repeat_with(|| entry(ROLE_COSIGNER)).take(crate::multisig::MAX_COSIGNERS);
    let sigs: Vec<SigEntry> = std::iter::once(entry(ROLE_SIGNER)).chain(cosigners).collect();
    assert_eq!(sigs.len(), crate::header::MAX_SIGNATURES as usize, "16 signatures, the list's most");
    let prize = crate::escrow::EscrowCreate {
        template: crate::escrow::template::DECISION_PRIZE,
        asset_id: r.currency_asset,
        ..Default::default()
    };
    let create = Op::EscrowCreate(Box::new(prize));
    let with = |retries: u8| {
        let mut x = r.clone();
        x.escrow_end_retries = retries;
        x
    };
    // chain-tx's bound, with the principal's policy, and its parts from the
    // code's prices.
    let bound = |retries: u8| {
        crate::work::admission_bound(&create, &sigs, &with(retries), true).expect("an escrow create is priced")
    };
    let parts = |retries: u8| {
        CREATE
            + prize_items(retries)
            + 15 * r.prices().cosigner()
            + 16 * crate::work::WEBAUTHN_SIG_WORK
            + (crate::work::ENVELOPE_STATE_BYTES + CREATE_STATE_BYTES) * u64::from(r.state_ru_per_byte)
            + crate::work::POLICY_READ_MAX
    };
    assert_eq!((bound(9), bound(10)), (parts(9), parts(10)));
    assert_eq!((bound(9), bound(10)), (5_691_864, 6_015_064));
    // W's class reads: one EverydaySpend, no Escrow.
    let payment = matches!(wallet_op_in(&create, 0, &r, EscrowRead::NotRead), Some(WalletOp::Payment { .. }));
    let class_reads = u64::from(payment) + u64::from(escrow_read(&create).is_some());
    assert_eq!(class_reads, 1, "a create in the currency reads W's EverydaySpend alone");
    let wallet_bound = WALLET_POLICY_READ_MAX + class_reads * r.prices().read();
    assert_eq!(wallet_bound, 48_240 + 3_700);
    // Step 9's least: with or without the principal's own policy, with or
    // without W's record, in fee mode `mode`.
    let least = |retries: u8, principal_policy: bool, w_record: bool, mode: u8| {
        let x = with(retries);
        let sponsor = sponsor_work(mode, x.prices()) + sponsor_state(mode) * u64::from(x.state_ru_per_byte);
        let w = if w_record { wallet_bound } else { 0 };
        crate::work::admission_bound(&create, &sigs, &x, principal_policy).expect("priced") + sponsor + w
    };
    let at = |principal_policy, w_record, mode| {
        (least(9, principal_policy, w_record, mode), least(10, principal_policy, w_record, mode))
    };
    // Not sponsored: both policies, the brief's figures; W's alone, principal
    // zero; the principal's alone, W with no record, chain-tx's bound bare.
    assert_eq!(at(true, true, 3), (5_743_804, 6_067_004));
    assert_eq!(at(false, true, 3), (5_695_540, 6_018_740));
    assert_eq!(at(true, false, 3), (5_691_864, 6_015_064));
    // No policy at all: step 9 refuses the co-signers (0x010F), but even
    // its bound passes the floor at 10.
    assert_eq!(at(false, false, 3), (5_643_600, 5_966_800));
    // The most: sponsored in fee mode 1 (no signature of its own, so the 16
    // stay passkeys), its sponsorWork and SponsorUse record, 18,900. Fee
    // mode 2's sponsor signs with a secp256k1 key in one of the 16 places,
    // which costs less than the co-signer it displaces.
    assert_eq!(at(true, true, 1), (5_762_704, 6_085_904));
    // Every case: the most at 9 fits, the least at 10 does not.
    let (mut most_at_9, mut least_at_10) = (0, u64::MAX);
    for principal_policy in [true, false] {
        for w_record in [true, false] {
            for mode in [3, 1] {
                most_at_9 = most_at_9.max(least(9, principal_policy, w_record, mode));
                least_at_10 = least_at_10.min(least(10, principal_policy, w_record, mode));
            }
        }
    }
    assert_eq!((most_at_9, least_at_10), (5_762_704, 5_966_800));
    assert!(most_at_9 <= PTDH_MIN_MAX_TX_WORK, "9 retries fit, whatever the case");
    assert!(least_at_10 > PTDH_MIN_MAX_TX_WORK, "10 do not, whatever the case");
}
