//! Rule version 17's row as the first chain composes it: `Rules::v1`, then
//! each row of `versions::FIRST_CHAIN` through row 17, its definition and
//! its entry, with ethStart a test's. Row 17 opens delayed large payments,
//! founder-run champions and co-signing over row 16 ("Delayed large
//! payments: rule version 17", "Founder-run champions: rule version 17",
//! "Co-signing through a wallet's own rules: rule version 17",
//! the draft rules). From signed bytes to state with
//! section 6's fee step, as rv17_member_approvals.rs runs them:
//! - the composed rule set: the three families open, the row's entry in
//!   force, no fault, rule version 16's opening none of them, and the
//!   switch inheriting the last row's definition;
//! - step 9's bound for the worst member approval, a payment at principal
//!   zero with 15 role-8 groups of one passkey each, all sixteen entries
//!   phone-alone: with entry 0 W's own key, and with a key of W that isn't,
//!   whose Receivable check, 3,700, the bound counts once; and the work it
//!   uses within the bound on `ruUsed`, that check charged once;
//! - step 9's bounds with W's tip, which adds W's MoneySpend read and its
//!   150 bytes: the payment with entry 0 W's own key; the payment and the
//!   rule change with entry 0 another key of W, at `stateRuPerByte` 50 and
//!   51; and W's approval with its phone alone and no group;
//! - the seven operations of rule version 18's bridge, messaging devices,
//!   and decision export and delivery jobs families that holds.py's
//!   `NOT_PAYMENTS` lists together, and the window's table counts as no
//!   payments: the decision export's and the delivery
//!   jobs' four count nothing, and row 18 opens the seven, no row before.
//!   `NOT_PAYMENTS` lists rule version 18's other operations too:
//!   BRIDGE_BURN, champion key creation's two, curation's four,
//!   APPROVAL_PROVE, the 6529 NFT content changes' four and private
//!   groups' six, each named at `NO_PAYMENTS_18`; this file runs none of
//!   them;
//! - at a test row 18 with messaging devices, which the window counts as no
//!   payments, a device set and remove by a wallet with an EVERYDAY rule.
//!
//! Each bound is pinned with `maxWork` at it, admitted, and one RU under
//! it, refused 0x1009 naming header field 14, free. The figures are the
//! reference's (`approve17`, `approve17_bound` and `approve17_shape`,
//! proposals.py).

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::handlers::proposal_actions as pa_exec;
use chain_exec::tdh::{HeldLists, Lists};
use chain_exec::typed::{
    self, AccountPolicy, IdentityImport, Meta, PendingPolicy, Principal, Proposal2, StoredProposal, TdhDay,
};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_exec::{membership, money, nonce, policy, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, Op, PendingClaim, RECIPIENT_ADDRESS};
use chain_tx::proposal_actions::{Action, ProposalApprove3, ProposalCreate2, ACT_APPROVE, PHONE_ALONE_FLAG};
use chain_tx::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};
use chain_tx::schedule::TEST_ETH_START;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::versions;
use chain_tx::wallet_rules::{WalletPolicy, SOLO_STOP_NONE};

const NET: B32 = [0x7d; 32];
const S: B32 = [0x5d; 32];
const X: B32 = [0xa3; 32];
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;
const DAY: u32 = 20_833;
const ONE: u128 = 1_000_000_000_000_000_000;
const TO: [u8; 20] = [0x5e; 20];
const WORK: u64 = 6_000_000;

/// Entry 0's Receivable check: from rule version 17 its key, when it is not
/// W's own, costs a read, in the meter and in step 9's bound
/// (the draft rules, lines 25388-25392 and :28433-28437).
const RECEIVABLE_CHECK: u64 = 3_700;

/// W's tip at 50 RU a byte: W's MoneySpend read and its 150 bytes, in step
/// 9's bound as in the meter (:25392-25395, and the price row at :28418).
const TIP_AT_50: u64 = 3_700 + 150 * 50;

/// Step 9's bound for the worst member approval, a payment at principal
/// zero with 15 groups, untipped, entry 0 W's own key:
/// `approve17_bound("payment", entry0_own=True)`.
const OWN_LEAST: u64 = 3_566_182;

/// The same with entry 0 a key of W that isn't W's own,
/// `approve17_bound("payment")`: the spec's 3,581,082 less W's tip
/// (:25445-25454).
const NOT_OWN_LEAST: u64 = 3_569_882;

/// The bound on that approval's `ruUsed`, `approve17("payment")`: the
/// table's 4,142,682 less W's tip (:25406, :25428-25435).
const NOT_OWN_BOUND: u64 = 4_131_482;

/// Step 9's bound with W's tip, entry 0 W's own key:
/// `approve17_bound("payment", entry0_own=True, tip=True)`.
const OWN_TIPPED_LEAST: u64 = 3_577_382;

/// Step 9's bound with W's tip, entry 0 another key of W, at 50 and at 51
/// RU a byte: `approve17_bound("payment", tip=True)` (:25451-25454,
/// :25455-25463). At 51 it grows by the envelope's 236 bytes and
/// MoneySpend's 150.
const PAY_TIPPED_LEAST: [u64; 2] = [3_581_082, 3_581_468];

/// The same for the rule change, `approve17_bound("rule", tip=True)`,
/// whose action is a policy at its most, 2,000 bytes: hashing it is 4,000
/// (`RULE_HASHING_MOST`; the draft rules, lines 25411-25412 and :25451-25454 at
/// the reference).
const RULE_TIPPED_LEAST: [u64; 2] = [3_273_208, 3_273_594];

/// The rule change's hashing in `RULE_TIPPED_LEAST`. Step 9 counts 2 RU a
/// byte of the action the approval carries (5.4's APPROVE opVersion 3 row,
/// the draft rules; `proposal_actions::hashing`),
/// so for a smaller policy its bound is less by the difference.
const RULE_HASHING_MOST: u64 = 4_000;

/// Step 9's bound for W's tipped approval of a payment with its phone
/// alone, W's own key, and no group: the second figure of
/// `approve17_shape("payment", groups=(), entry0_own=True, tip=True)`.
const PHONE_TIPPED_LEAST: u64 = 1_137_442;

const _: () = assert!(NOT_OWN_LEAST == OWN_LEAST + RECEIVABLE_CHECK);
const _: () = assert!(OWN_TIPPED_LEAST == OWN_LEAST + TIP_AT_50);
const _: () = assert!(PAY_TIPPED_LEAST[0] == NOT_OWN_LEAST + TIP_AT_50);
const _: () = assert!(PAY_TIPPED_LEAST[1] == PAY_TIPPED_LEAST[0] + 236 + 150);
const _: () = assert!(RULE_TIPPED_LEAST[1] == RULE_TIPPED_LEAST[0] + 236 + 150);

/// Seven operations of the families that open at rule version 18 that
/// "Delayed large payments: rule version 17" counts as no payments, beside
/// the arms of BATCH_TRANSFER, BRIDGE_LOCK and DELIVERY_JOB_FUND
/// (the draft rules; holds.py's `NOT_PAYMENTS`,
/// lines 192-204 there): MLS_DEVICE_SET and MLS_DEVICE_REMOVE (messaging
/// devices), DECISION_EXPORT_SET, DECISION_EXPORT, DELIVERY_FEE_CLAIM and
/// DELIVERY_JOB_SETTLE (decision export and delivery jobs) and
/// BRIDGE_REFUND (the bridge). Each counts nothing, so the window refuses
/// none of them 0x0432 for a wallet with an EVERYDAY rule; holds.py's
/// `UNCLASSED` is empty there (line 244).
///
/// At the reference, holds.py's `NOT_PAYMENTS` lists rule version
/// 18's other operations too, which this file doesn't run: BRIDGE_BURN
/// (the bridge); CHAMPION_LIST and CHAMPION_RELEASE (champion key
/// creation); CURATION_CREATE, CURATION_REPLACE, CURATION_CLOSE and
/// CURATION_ENTRY_SET (curation); APPROVAL_PROVE (6529 Approvals v2 on
/// Ethereum); CONTENT_SET, CONTENT_ACCEPT, POWER_RENOUNCE and POWER_CANCEL
/// (the 6529 NFT content changes); and PRIVATE_GROUP_CREATE,
/// KEY_EPOCH_COMMIT, KEY_EPOCH_PROPOSAL, KEY_EPOCH_REPAIR,
/// PRIVATE_GROUP_RESTART and PRIVATE_GROUP_PAYER_SET (private groups).
const NO_PAYMENTS_18: [u16; 7] = [0x0210, 0x0211, 0x060B, 0x0D09, 0x0D0B, 0x0D0C, 0x1304];

// ------------------------------------------------------------ the rule set

/// The first chain's rule set at rule version `v`: `Rules::v1`, then each
/// row of the table through `v`, its definition and its entry's params, as
/// a schedule's entries raise it, with ethStart a test's
/// (`schedule::TEST_ETH_START`; the cut sets the real one).
fn composed(v: u32) -> Rules {
    let mut r = Rules::v1(NET);
    for at in 1..=v {
        r.version = at;
        if let Some(d) = versions::definition(at) {
            r.define(d);
        }
        if let Some(p) = versions::entry_params(at) {
            assert!(r.apply_params(&p).is_ok(), "rule version {at}'s entry applies");
        }
    }
    r.eth_start = TEST_ETH_START;
    r
}

/// Rule version 17's rule set (`composed`).
fn row17() -> Rules {
    composed(17)
}

/// Row 17 composed over row 16: rule version 17 opens delayed large
/// payments (`Rules::payments_held`), founder-run champions and co-signing,
/// its entry sets holdWindowFactor 10, holdDelayMs two days, holdLifeMs
/// seven days and walletCosignFromRuleVersion 17, and the rule set has no
/// fault. Rule version 16's opens none of the three. Row 18 follows it,
/// and the unscheduled switch at rule version 22 keeps row 21's definition.
#[test]
fn row_17_composes_its_three_families() {
    let r = row17();
    assert_eq!(r.version, 17);
    assert!(r.payments_held() && r.champions() && r.wallet_cosign_open());
    assert_eq!((r.hold_window_factor, r.hold_delay_ms, r.hold_life_ms), (10, 172_800_000, 604_800_000));
    assert_eq!(r.wallet_cosign_from_rule_version, 17);
    assert_eq!(r.state_ru_per_byte, 50);
    assert!(NOT_OWN_BOUND <= r.max_tx_work, "the bound on the worst approval's work within maxTxWork");
    assert_eq!(r.faults(), Vec::<String>::new());
    let r16 = composed(16);
    assert!(!r16.payments_held() && !r16.champions() && !r16.wallet_cosign_open());
    assert_eq!(FIRST_CHAIN_SWITCH_RULE_VERSION, 22);
    let last = versions::definition(21).expect("the last row");
    assert_eq!(versions::definition(20), Some(last));
    assert_ne!(Some(last), versions::definition(19));
    assert_eq!(versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION), Some(last));
    assert!(versions::allows_outbound(20));
    assert!(versions::allows_outbound(21));
    assert!(!versions::allows_outbound(FIRST_CHAIN_SWITCH_RULE_VERSION));
    const { assert!(!versions::SWITCH_SCHEDULABLE) };
}

/// `NO_PAYMENTS_18` under row 17's window: DECISION_EXPORT_SET,
/// DECISION_EXPORT, DELIVERY_FEE_CLAIM and DELIVERY_JOB_SETTLE, the four of
/// the decision export and the delivery jobs, each count nothing and debit
/// no currency (`holds::count`, `holds::debits_currency`), so none is
/// refused 0x0432. Rows 1 to 17 open none of the seven; row 18 opens all
/// seven at opVersion 1, and the switch keeps them.
#[test]
fn the_seven_no_payments_of_rule_version_18() {
    use chain_tx::delivery_ops::{DecisionExport, DeliveryFeeClaim, DeliveryJobSettle};
    use chain_tx::wave_ops::DecisionExportSet;
    let r = row17();
    assert!(r.payments_held());
    let set = DecisionExportSet {
        wave_id: [1; 32],
        decision_id: [2; 32],
        expected_export_version: 0,
        export_line: [0x44; 20],
        export_notice_sec: 86_400,
        export_window_sec: 604_800,
    };
    let four = [
        Op::DecisionExportSet(set),
        Op::DecisionExport(DecisionExport { decision_id: [2; 32], d: 9 }),
        Op::DeliveryFeeClaim(DeliveryFeeClaim { job_id: [6; 32] }),
        Op::DeliveryJobSettle(DeliveryJobSettle { job_id: [6; 32] }),
    ];
    for op in &four {
        let c = op.code();
        assert!(NO_PAYMENTS_18.contains(&c), "0x{c:04X}");
        assert_eq!(chain_tx::holds::count(op, &r), Ok(None), "0x{c:04X}");
        assert!(!chain_tx::holds::debits_currency(op, &r), "0x{c:04X}");
    }
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = versions::definition(v).unwrap();
        let open = v >= 18;
        assert!(NO_PAYMENTS_18.iter().all(|c| d.runs(*c, 1) == open), "rule version {v}");
    }
}

/// Messaging devices at a test row 18: row 17's rule set raised to rule
/// version 18 with `mls_devices::open` over its definition, the one family
/// of row 18's that this test needs. The window counts
/// neither MLS_DEVICE_SET nor MLS_DEVICE_REMOVE: neither can debit W's
/// currency, so each is no payment (the draft rules lines 28071-28079 at
/// the reference; `holds::count`). So member 0's wallet W, whose
/// default rules have an EVERYDAY rule, bound to X, is never refused
/// 0x0432 for them, and each goes at once: it runs in the block it is
/// sent, with no hold and nothing counted in W's window. Their classes
/// still decide who signs (P61 "Messaging devices and records", "Wallet
/// classes", lines 26126-26142): MLS_DEVICE_SET is
/// POLICY, which the phone alone fails (0x0212, the signature list) and
/// the phone with the backup meets; MLS_DEVICE_REMOVE takes the revoke
/// class, the phone alone.
#[test]
fn row_18s_devices_go_at_once_for_a_wallet_with_an_everyday_rule() {
    use chain_exec::typed::{Capability, MlsDevice, SessionKey};
    use chain_tx::mls_devices::{MlsDeviceRemove, MlsDeviceSet};
    let rules = chain_tx::mls_devices::opened(Rules { version: 18, ..row17() });
    assert!(rules.devices() && rules.payments_held());
    let ms: Vec<Member> = (0..3).map(member).collect();
    let ruled: Vec<Ruled> = ms.iter().map(Member::ruled).collect();
    let mut c = Chain::build(rules, &ruled, &[], |ws| s_policy(ws, 2));
    let (w, p, b) = (ms[0].w(), ms[0].p.clone(), ms[0].b.clone());
    bind_x(&mut c, &w);
    // X's session key, ACTIVE under a grant that lists MLS_DEVICE_SET and
    // ends in 60 days.
    let (key, grant) = ([0x5a; 32], [0x6a; 32]);
    let k = SessionKey { key_type: 2, grant_id: grant, status: SessionKey::ACTIVE, ..SessionKey::default() };
    typed::put(&mut c.s, &keys::session_key(&X, &key), &k).unwrap();
    let g = Capability {
        version: 1,
        grantor: X,
        grantee_kind: chain_tx::ops::GRANTEE_KEY,
        grantee: key,
        ops: vec![chain_tx::ops::code::MLS_DEVICE_SET],
        expires_at: T0 + 60 * DAY_MS,
        status: Capability::ACTIVE,
        ..Capability::default()
    };
    typed::put(&mut c.s, &keys::capability(&grant), &g).unwrap();
    let mut mls_sig_key = [0x66; 32];
    mls_sig_key[0] = 0x58;
    let set = Op::MlsDeviceSet(MlsDeviceSet {
        key_id: key,
        mls_sig_key,
        suites: vec![0x004E],
        last_resort_kp: vec![7; 100],
        inbox: vec![],
        expires_at: T0 + DAY_MS,
        expected_version: 0,
    });
    let remove = Op::MlsDeviceRemove(MlsDeviceRemove { key_id: key, expected_version: 1 });
    let device = keys::mls_device(&X, &key);
    let spent = chain_exec::holds::money_spend(&c.s, &w).unwrap();
    let t = T0 + 10;
    let alone = c.run(&tx(set.clone(), w, &p).principal(X), t);
    assert_eq!(alone, Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0)), "POLICY: the phone alone");
    assert_eq!(c.run(&tx(set, w, &p).co(&b).principal(X), t), Out::Ran(0, 0), "the phone with the backup");
    assert_eq!(typed::get::<MlsDevice, _>(&c.s, &device).unwrap().version, 1);
    assert_eq!(c.run(&tx(remove, w, &p).principal(X), t), Out::Ran(0, 0), "the revoke class: the phone alone");
    assert!(!records::exists(&c.s, &device).unwrap());
    assert_eq!(chain_exec::holds::held(&c.s, &w).unwrap(), None, "no hold");
    assert_eq!(chain_exec::holds::money_spend(&c.s, &w).unwrap(), spent, "nothing counted");
}

// ------------------------------------------------------------ a held payment

/// `op`'s body bytes, as a hold carries them.
fn body_of(op: &Op) -> Vec<u8> {
    let st = SignedTx {
        network_id: NET,
        header: TxHeader::default(),
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    st.body_bytes().unwrap()
}

/// PAYMENT_HOLD (0x0142) of `op`.
fn hold_of(op: &Op) -> Op {
    Op::PaymentHold(chain_tx::holds::PaymentHold {
        action: chain_tx::holds::HOLD,
        op_type: op.code(),
        op_version: op.version() as u8,
        body: body_of(op),
        hold_id: ZERO32,
    })
}

/// Delayed large payments end to end on the table's own row 17, where the
/// other holds cases run on a preview rule set over rule version 10: W,
/// member 0's wallet under the default rules (EVERYDAY its phone, MONEY its
/// phone with its recovery code, 100 a day), sends 2,000 at principal
/// zero to address `to`, which has signed before when `signed` (its
/// Receivable written first). Past the window, holdWindowFactor (0x0691)
/// 10 x 100, 1,000, the send is refused under MONEY 0x042F naming body
/// field 2, free. PAYMENT_HOLD of it by MONEY's signers runs; one
/// millisecond before holdDelayMs (0x0692, two days) has passed the send is
/// still past the window. The chain, W, the currency, the send and the time
/// it falls due.
///
/// What the send does at that time depends on `to`, since row 17 keeps
/// held transfers (P61 "Held transfers from addresses", open since rule
/// version 11): to an address that has signed, the 2,000 lands at once
/// (`a_large_payment_waits_its_hold_on_row_17`); to one that never has, it
/// is at least minPendingAmount, so it pends until that address claims it
/// (`a_large_payment_to_an_address_that_never_signed_pends_until_claimed`).
fn held_send(to: &[u8; 20], signed: bool) -> (Chain, Member, B32, Tx, u64) {
    let ms: Vec<Member> = (0..3).map(member).collect();
    let ruled: Vec<Ruled> = ms.iter().map(Member::ruled).collect();
    let mut c = Chain::build(row17(), &ruled, &[], |ws| s_policy(ws, 2));
    if signed {
        records::write(&mut c.s, &keys::receivable(to), vec![]).unwrap();
    }
    let (w, p, b) = (ms[0].w(), ms[0].p.clone(), ms[0].b.clone());
    let coin = cur(&c.rules);
    money::credit(&mut c.s, HolderKind::Address, &address_word(&w), &coin, 10_000 * ONE).unwrap();
    let big = Op::BalanceTransfer(BalanceTransfer {
        asset_id: coin,
        amount: 2_000 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(to),
        memo: ZERO32,
    });
    let delay = c.rules.hold_delay_ms;
    assert_eq!((c.rules.hold_window_factor, delay), (10, 2 * DAY_MS));
    let over = Out::Refused(Reject::field(codes::OVER_WINDOW, 2, 0));
    let t = T0 + 10;
    let send = tx(big.clone(), w, &p).co(&b);
    assert_eq!(c.run(&send, t), over, "past the window");
    assert_eq!(c.run(&tx(hold_of(&big), w, &p).co(&b), t), Out::Ran(0, 0), "the hold");
    assert!(chain_exec::holds::held(&c.s, &w).unwrap().is_some(), "W holds it");
    assert_eq!(c.run(&send, t + delay - 1), over, "not yet due");
    (c, ms[0].clone(), coin, send, t + delay)
}

/// `held_send` to TO, an address that has signed before: at holdDelayMs
/// the send goes, TO's own balance gains the 2,000 at once, nothing pends,
/// and the hold is used.
#[test]
fn a_large_payment_waits_its_hold_on_row_17() {
    let (mut c, m, coin, send, due) = held_send(&TO, true);
    let w = m.w();
    let to = |c: &Chain| money::balance(&c.s, HolderKind::Address, &address_word(&TO), &coin).unwrap();
    let before = to(&c);
    assert_eq!(c.run(&send, due), Out::Ran(0, 0), "due: it goes");
    assert_eq!(to(&c) - before, 2_000 * ONE, "TO gains it at once");
    let id = ids::pending_id(&address_word(&w), 0);
    assert!(!records::exists(&c.s, &keys::pending(&id)).unwrap(), "nothing pends");
    assert!(chain_exec::holds::held(&c.s, &w).unwrap().is_none(), "the hold used");
}

/// `held_send` to an address that has never signed, member 3's phone
/// address with no record yet. At holdDelayMs the send goes and the hold is
/// used, but the 2,000 is at least minPendingAmount and the address is not
/// proven, so the credit pends (P61 "Held transfers from addresses"):
/// Balance[PENDING] under pendingId(W's address word, 0) holds it, its
/// record names the address and W's address word, and it expires
/// pendingExpiryMs after the send; the address's own balance is still 0.
/// The composed row keeps minPendingAmount at 1 coin: 1 coin less 1 wei
/// from member 1, under the window, lands at the address at once and opens
/// no item. Then the address signs up, its wallet record and its keys'
/// Receivables and no coins, and claims it with PENDING_CLAIM signed by its
/// phone (EVERYDAY), the claim's fee paid from what it claims (1.35's fee
/// coverage with the claimed total as the payer's balance): the 2,000
/// reaches its balance, less at most the claim's maxFee of 20, and the
/// pending credit is closed.
#[test]
fn a_large_payment_to_an_address_that_never_signed_pends_until_claimed() {
    let r = member(3);
    let to_w = r.w();
    let (mut c, m, coin, send, due) = held_send(&to_w, false);
    let w = m.w();
    let bal = |c: &Chain, k: HolderKind, h: &B32| money::balance(&c.s, k, h, &coin).unwrap();
    assert!(2_000 * ONE >= c.rules.min_pending_amount, "the send is at least minPendingAmount");
    assert_eq!(c.run(&send, due), Out::Ran(0, 0), "due: it goes");
    assert!(chain_exec::holds::held(&c.s, &w).unwrap().is_none(), "the hold used");
    let id = ids::pending_id(&address_word(&w), 0);
    assert_eq!(bal(&c, HolderKind::Pending, &id), 2_000 * ONE, "it pends");
    let pen = typed::get::<typed::Pending, _>(&c.s, &keys::pending(&id)).unwrap();
    assert_eq!((pen.recipient, pen.sender), (to_w, address_word(&w)));
    assert_eq!(pen.expires_ms, due + c.rules.pending_expiry_ms, "it returns after pendingExpiryMs");
    assert_eq!(bal(&c, HolderKind::Address, &address_word(&to_w)), 0, "nothing at the address yet");
    assert_eq!(c.rules.min_pending_amount, ONE, "minPendingAmount on the composed row");
    let m1 = member(1);
    let small = Op::BalanceTransfer(BalanceTransfer {
        asset_id: coin,
        amount: ONE - 1,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&to_w),
        memo: ZERO32,
    });
    assert_eq!(c.run(&tx(small, m1.w(), &m1.p).co(&m1.b), due + 10), Out::Ran(0, 0), "under minPendingAmount");
    assert_eq!(bal(&c, HolderKind::Address, &address_word(&to_w)), ONE - 1, "under minPendingAmount: at once");
    let id1 = ids::pending_id(&address_word(&m1.w()), 0);
    assert!(!records::exists(&c.s, &keys::pending(&id1)).unwrap(), "nothing pends under the minimum");
    let x = r.ruled();
    wallet::put(&mut c.s, &x.w, &WalletRecord::first(x.pol.clone()), false).unwrap();
    for k in &x.keys {
        records::write(&mut c.s, &keys::receivable(&k.address()), vec![]).unwrap();
    }
    let before = bal(&c, HolderKind::Address, &address_word(&to_w));
    let claim = Op::PendingClaim(PendingClaim { pending_ids: vec![id] });
    assert_eq!(c.run(&tx(claim, to_w, &r.p), due + 1_000), Out::Ran(0, 0), "the claim");
    let got = bal(&c, HolderKind::Address, &address_word(&to_w)) - before;
    assert!(got <= 2_000 * ONE && 2_000 * ONE - got <= 20 * ONE, "the 2,000 reaches it, less the claim's fee: {got}");
    assert!(!records::exists(&c.s, &keys::pending(&id)).unwrap(), "the claim closes it");
    assert_eq!(bal(&c, HolderKind::Pending, &id), 0);
}

// ------------------------------------------------------------ step 9's bounds

/// One RU under `least`, `x` is refused 0x1009 naming header field 14,
/// free; at `least` step 9 admits it.
fn bound_at(c: &mut Chain, x: &dyn Fn(u64) -> Tx, least: u64, t: u64) {
    assert_eq!(c.run(&x(least - 1), t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)), "under {least}");
    let out = c.run(&x(least), t);
    assert!(matches!(out, Out::Ran(..)), "admitted at {least}: {out:?}");
}

/// The worst member approval (`pay16`), untipped, all sixteen entries
/// phone-alone. Step 9's bound is `OWN_LEAST` with entry 0 W's own key, and
/// `NOT_OWN_LEAST`, 3,700 more, with a key of W that isn't W's own: its
/// Receivable check, counted once. At `NOT_OWN_BOUND`, the bound on its
/// work, the approval runs either way: every bit set, every entry flagged,
/// each member's CoSpend counting the amount, the work used within the
/// bound, and with a key that isn't W's own exactly the Receivable check
/// more than with W's own.
#[test]
fn worst_payment_approval_entry_0_not_w_s_own() {
    let t = T0 + 1_000;
    for (own, least) in [(true, OWN_LEAST), (false, NOT_OWN_LEAST)] {
        let (mut c, _, x) = pay16(row17(), own, false);
        bound_at(&mut c, &x, least, t);
    }
    let mut used = Vec::new();
    for own in [true, false] {
        let (mut c, id, x) = pay16(row17(), own, false);
        c.ok(&x(NOT_OWN_BOUND), t);
        assert!(c.last_ru <= NOT_OWN_BOUND);
        let p = c.proposal(&id);
        assert_eq!(p.member_bits, 0xffff);
        assert_eq!(p.marks.len(), 16);
        assert!(p.marks.iter().all(|m| m.member & PHONE_ALONE_FLAG != 0), "every entry phone-alone");
        for i in 0..16 {
            assert_eq!(c.co_spend(&member(i).w()), ONE);
        }
        used.push(c.last_ru);
    }
    assert_eq!(used[1], used[0] + RECEIVABLE_CHECK, "entry 0's Receivable check, charged once");
}

/// Step 9's bounds with W's tip: the worst payment approval (`pay16`) with
/// entry 0 W's own key, `OWN_TIPPED_LEAST` at 50 RU a byte; with entry 0
/// another key of W, the payment's and the rule change's (`rule16`),
/// `PAY_TIPPED_LEAST` and `RULE_TIPPED_LEAST` at 50 and at 51. Each holds
/// W's MoneySpend read and its 150 bytes at the rule set's
/// `stateRuPerByte`. The rule change's policy, sixteen members, is under
/// 2,000 bytes, so its bound is `RULE_TIPPED_LEAST` less what its hashing
/// falls short of `RULE_HASHING_MOST`.
#[test]
fn tipped_approval_bounds() {
    let t = T0 + 1_000;
    let (mut c, _, x) = pay16(row17(), true, true);
    bound_at(&mut c, &x, OWN_TIPPED_LEAST, t);
    for (i, ru) in [50, 51].into_iter().enumerate() {
        let (mut c, _, x) = pay16(row17(), false, true);
        c.rules.state_ru_per_byte = ru;
        bound_at(&mut c, &x, PAY_TIPPED_LEAST[i], t);
        let (mut c, x, hashed) = rule16(row17());
        assert!(0 < hashed && hashed < RULE_HASHING_MOST, "the policy's hashing, {hashed}");
        c.rules.state_ru_per_byte = ru;
        bound_at(&mut c, &x, RULE_TIPPED_LEAST[i] - (RULE_HASHING_MOST - hashed), t);
    }
}

/// W's tipped approval of S's payment with its phone alone, which meets
/// W's MONEY rule, entry 0 W's own key and no group (`pay3`): step 9's
/// bound is `PHONE_TIPPED_LEAST`, W's CoSpend read and the test counted at
/// their most beside the tip. One RU under it, 0x1009 naming header field
/// 14, free; at it the approval runs: W's bit set, no entry flagged, and
/// no CoSpend counted, since the phone meets MONEY.
#[test]
fn tipped_phone_approval_bound() {
    let t = T0 + 1_000;
    let (mut c, w, id, x) = pay3(row17());
    assert_eq!(c.run(&x(PHONE_TIPPED_LEAST - 1), t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    c.ok(&x(PHONE_TIPPED_LEAST), t);
    assert!(c.last_ru <= PHONE_TIPPED_LEAST);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b001);
    assert!(p.marks.iter().all(|m| m.member & PHONE_ALONE_FLAG == 0), "no entry phone-alone");
    assert_eq!(c.co_spend(&w), 0, "no CoSpend counted");
}

// ------------------------------------------------------------ worlds

/// S of sixteen members, each a passkey-born wallet with the default rules;
/// W, member 0, alone bound, to X, creates a payment of one coin at
/// principal X with its phone and recovery code. Then W's record holds its
/// rules over `k`, entry 0's key of the approval: member 0's phone, W's own
/// key, or with `own` false a second phone, W staying at its first phone's
/// address. Untipped they are the default rules over `k`, so `k` signs as
/// a phone alone, and every member's record is at 4,020 bytes, the most
/// step 9 reads. Tipped they are `alone`'s over `k`, which meets MONEY and
/// so carries the tip. The proposal's id, and the approval at `maxWork`:
/// entry 0, then each other member's phone as a group, sixteen entries.
fn pay16(rules: Rules, own: bool, tipped: bool) -> (Chain, B32, impl Fn(u64) -> Tx) {
    let ms: Vec<Member> = (0..16).map(member).collect();
    let ruled: Vec<Ruled> = ms.iter().map(Member::ruled).collect();
    let mut c = Chain::build(rules, &ruled, &[], |ws| s_policy(ws, 2));
    let (w, first) = (ms[0].w(), ms[0].clone());
    bind_x(&mut c, &w);
    let action = pay(&c.rules, ONE);
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), w, &first.p).co(&first.b).principal(X), T0));
    let k = if own { first.p.clone() } else { second_phone() };
    let pol = if tipped { alone(&k) } else { default_policy(&k, &first.b, &first.r) };
    put_rules(&mut c, &w, pol, &k);
    if !tipped {
        for y in &ms {
            at_its_largest(&mut c, &y.w());
        }
    }
    let (tip, groups) = (u128::from(tipped), ms[1..].to_vec());
    let x = move |max_work| {
        let mut x = tx(approve(id, exp, action.clone(), ACT_APPROVE), w, &k).max_work(max_work).tip(tip);
        for g in &groups {
            x = x.group(g, &[&g.p]);
        }
        x
    };
    (c, id, x)
}

/// S of sixteen members, its POLICY rule two of them; member 0 creates a
/// rule change at principal zero with its phone and recovery code. Then W,
/// member 0, holds `alone`'s rules over a second phone, W staying at its
/// first phone's address, and each other member `alone`'s over its phone,
/// so each key alone meets POLICY, the class of an approval of a rule
/// change, and W's meets MONEY. W's tipped approval at `maxWork`: entry 0
/// the second phone, then each other member's phone as a group; and what
/// hashing the policy it carries costs (`proposal_actions::hashing`).
fn rule16(rules: Rules) -> (Chain, impl Fn(u64) -> Tx, u64) {
    let ms: Vec<Member> = (0..16).map(member).collect();
    let ruled: Vec<Ruled> = ms.iter().map(Member::ruled).collect();
    let mut c = Chain::build(rules, &ruled, &[], |ws| s_policy(ws, 2));
    let ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 1));
    let hashed = chain_tx::proposal_actions::hashing(&new);
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), ws[0], &ms[0].p).co(&ms[0].b), T0));
    let p2 = second_phone();
    put_rules(&mut c, &ws[0], alone(&p2), &p2);
    for g in &ms[1..] {
        put_rules(&mut c, &g.w(), alone(&g.p), &g.p);
    }
    let (w, groups) = (ws[0], ms[1..].to_vec());
    let x = move |max_work| {
        let mut x = tx(approve(id, exp, new.clone(), ACT_APPROVE), w, &p2).max_work(max_work).tip(1);
        for g in &groups {
            x = x.group(g, &[&g.p]);
        }
        x
    };
    (c, x, hashed)
}

/// S of three default members and Z, a plain member and X's wallet, which
/// creates a payment of 25 coins at principal X; then W, member 0, holds
/// `alone`'s rules over its phone, which meets W's MONEY rule. W's address,
/// the proposal's id, and W's tipped approval with its phone alone at
/// `maxWork`.
fn pay3(rules: Rules) -> (Chain, [u8; 20], B32, impl Fn(u64) -> Tx) {
    let ms: Vec<Member> = (0..3).map(member).collect();
    let ruled: Vec<Ruled> = ms.iter().map(Member::ruled).collect();
    let z = Wallet::from_seed(b"rv17 row plain Z");
    let mut c = Chain::build(rules, &ruled, std::slice::from_ref(&z), |ws| s_policy(ws, 2));
    bind_x(&mut c, &z.address());
    let action = pay(&c.rules, 25 * ONE);
    let exp = T0 + 10 * DAY_MS;
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), z.address(), &zk).principal(X), T0));
    let (w, p) = (ms[0].w(), ms[0].p.clone());
    put_rules(&mut c, &w, alone(&p), &p);
    let x = move |max_work| {
        let x = tx(approve(id, exp, action.clone(), ACT_APPROVE), w, &p);
        x.max_work(max_work).tip(1)
    };
    (c, w, id, x)
}

/// Wallet `w`'s record replaced by a first record of `pol`, with `k`'s
/// Receivable written.
fn put_rules(c: &mut Chain, w: &[u8; 20], pol: WalletPolicy, k: &Key) {
    wallet::put(&mut c.s, w, &WalletRecord::first(pol), false).unwrap();
    records::write(&mut c.s, &keys::receivable(&k.address()), vec![]).unwrap();
}

/// Wallet `w`'s record at 4,020 bytes, the most step 9 reads
/// (`decodes_at`).
fn at_its_largest(c: &mut Chain, w: &[u8; 20]) {
    let k = wallet::key(w);
    let whole = c.s.get(&k).unwrap().unwrap();
    c.s.set(&k, decodes_at(&whole, 4_020)).unwrap();
}

// ------------------------------------------------------------ keys and rules

#[derive(Clone)]
enum Key {
    Eth(Wallet),
    Raw(P256Wallet),
    Pass(Passkey),
}

impl Key {
    fn address(&self) -> [u8; 20] {
        match self {
            Key::Eth(k) => k.address(),
            Key::Raw(k) => k.address(),
            Key::Pass(k) => k.address(),
        }
    }
    fn key_type(&self) -> u8 {
        match self {
            Key::Eth(_) => 1,
            Key::Raw(_) => 5,
            Key::Pass(_) => 6,
        }
    }
    fn entry(&self, id: &B32, role: u8) -> SigEntry {
        let e = match self {
            Key::Eth(k) => k.entry(id),
            Key::Raw(k) => k.entry(id),
            Key::Pass(k) => k.entry(id),
        };
        SigEntry { role, ..e }
    }
    /// A WALLET_COSIGNER entry (role 8) for wallet `w`.
    fn entry8(&self, id: &B32, w: &[u8; 20]) -> SigEntry {
        match self {
            Key::Eth(k) => k.wallet_cosigner_entry(id, w, &NET),
            Key::Raw(k) => k.wallet_cosigner_entry(id, w, &NET),
            Key::Pass(k) => k.wallet_cosigner_entry(id, w, &NET),
        }
    }
}

/// A passkey-born member wallet at its phone's address, with the default
/// wallet rules over its phone P, its recovery code B and its contact R.
#[derive(Clone)]
struct Member {
    p: Key,
    b: Key,
    r: Key,
}

impl Member {
    fn w(&self) -> [u8; 20] {
        self.p.address()
    }
    fn ruled(&self) -> Ruled {
        Ruled {
            w: self.w(),
            pol: default_policy(&self.p, &self.b, &self.r),
            keys: vec![self.p.clone(), self.b.clone(), self.r.clone()],
        }
    }
}

fn member(i: usize) -> Member {
    Member {
        p: Key::Pass(Passkey::new(format!("rv17 row phone {i}").as_bytes(), "6529.io")),
        b: Key::Raw(P256Wallet::from_seed(format!("rv17 row recovery code {i}").as_bytes())),
        r: Key::Eth(Wallet::from_seed(format!("rv17 row contact {i}").as_bytes())),
    }
}

/// A second phone of member 0's wallet W: a key of W that isn't W's own,
/// since W sits at its first phone's address.
fn second_phone() -> Key {
    Key::Pass(Passkey::new(b"rv17 row phone 0, its second", "6529.io"))
}

/// A wallet with rules: its address, its policy and its keys.
#[derive(Clone)]
struct Ruled {
    w: [u8; 20],
    pol: WalletPolicy,
    keys: Vec<Key>,
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}
fn all(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ALL, inputs.to_vec(), vec![])
}
fn any(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ANY, inputs.to_vec(), vec![])
}
fn at_least(n: u8, k: u8) -> PolicyNode {
    PolicyNode::new(node::AT_LEAST, (0..n).collect(), vec![k])
}

/// The default wallet (1.29): MONEY ALL [P, B]; POLICY P with B or R;
/// RECOVERY ANY [B, R]; EVERYDAY P; STOP B, or P with R; 100 a day.
fn default_policy(p: &Key, b: &Key, r: &Key) -> WalletPolicy {
    let mk = |k: &Key, kind| PolicyMember { kind, id: address_word(&k.address()) };
    WalletPolicy::from_rules(
        vec![mk(p, MEMBER_WALLET), mk(b, MEMBER_WALLET), mk(r, MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        100 * ONE,
        7,
    )
}

/// Wallet rules under which `k` alone meets MONEY, POLICY and EVERYDAY,
/// 100 a day.
fn alone(k: &Key) -> WalletPolicy {
    let only = PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) };
    WalletPolicy::from_rules(
        vec![only],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)]), (class::EVERYDAY, vec![m(0)])],
        100 * ONE,
        7,
    )
}

/// S's policy over `ws`: MONEY `money` members once T0 has passed (a time
/// node, so a proposal-mode rule), POLICY `k` of them, RECOVERY two.
fn s_rules(ws: &[[u8; 20]], money: u8, k: u8) -> Policy {
    let n = ws.len() as u8;
    let members = ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let mut money_rule: Vec<PolicyNode> = (0..n).map(m).collect();
    money_rule.push(at_least(n, money));
    money_rule.push(PolicyNode::new(node::AFTER, vec![], (T0 - DAY_MS).to_be_bytes().to_vec()));
    money_rule.push(all(&[n, n + 1]));
    let rule = |k: u8| -> Vec<PolicyNode> { (0..n).map(m).chain(std::iter::once(at_least(n, k))).collect() };
    Policy::from_rules(members, vec![(class::MONEY, money_rule), (class::POLICY, rule(k)), (class::RECOVERY, rule(2))])
}

/// S's policy over `ws` with MONEY two members, POLICY `k`.
fn s_policy(ws: &[[u8; 20]], k: u8) -> Policy {
    s_rules(ws, 2, k)
}

fn cur(r: &Rules) -> B32 {
    r.currency_asset
}

// ------------------------------------------------------------ the chain

/// What step 9 and the handler made of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Out {
    /// Executed: code and detail.
    Ran(u16, u32),
    Refused(Reject),
}

/// A transaction to build: the operation, its wallet W (the header's
/// `keyId`), entry 0's key, its co-signers, its role-8 entries (wallet,
/// key), principal, `maxWork` and `tipPerRu`.
#[derive(Clone)]
struct Tx {
    op: Op,
    w: [u8; 20],
    by: Key,
    cos: Vec<Key>,
    g8: Vec<([u8; 20], Key)>,
    principal: B32,
    max_work: u64,
    tip: u128,
}

/// Signed for the rule version in force; `maxWork` 6,000,000 and `maxFee`
/// 20 coins; no tip (`tip` sets one).
fn tx(op: Op, w: [u8; 20], by: &Key) -> Tx {
    Tx { op, w, by: by.clone(), cos: vec![], g8: vec![], principal: ZERO32, max_work: WORK, tip: 0 }
}

impl Tx {
    fn co(mut self, k: &Key) -> Tx {
        self.cos.push(k.clone());
        self
    }
    /// A group: member `x`'s wallet, signed by `keys`.
    fn group(mut self, x: &Member, keys: &[&Key]) -> Tx {
        for k in keys {
            self.g8.push((x.w(), (*k).clone()));
        }
        self
    }
    fn principal(mut self, p: B32) -> Tx {
        self.principal = p;
        self
    }
    fn max_work(mut self, max_work: u64) -> Tx {
        self.max_work = max_work;
        self
    }
    fn tip(mut self, tip_per_ru: u128) -> Tx {
        self.tip = tip_per_ru;
        self
    }
}

struct Chain {
    s: State,
    rules: Rules,
    held: HeldLists,
    /// The last executed transaction's `ruUsed`.
    last_ru: u64,
}

impl Chain {
    /// S of the `ruled` wallets, then the `plain` ones, its policy from
    /// `s_pol`; S holds 100, each member 1,000; the identity import done;
    /// TDH day DAY applied.
    fn build(rules: Rules, ruled: &[Ruled], plain: &[Wallet], s_pol: impl FnOnce(&[[u8; 20]]) -> Policy) -> Chain {
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let cur = cur(&rules);
        for x in ruled {
            wallet::put(&mut s, &x.w, &WalletRecord::first(x.pol.clone()), false).unwrap();
            for k in &x.keys {
                records::write(&mut s, &keys::receivable(&k.address()), vec![]).unwrap();
            }
            money::credit(&mut s, HolderKind::Address, &address_word(&x.w), &cur, 1_000 * ONE).unwrap();
        }
        for w in plain {
            records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
            money::credit(&mut s, HolderKind::Address, &w.key_id(), &cur, 1_000 * ONE).unwrap();
        }
        let mut ws: Vec<[u8; 20]> = ruled.iter().map(|x| x.w).collect();
        ws.extend(plain.iter().map(Wallet::address));
        let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&S), &sp).unwrap();
        policy::put(&mut s, &S, &AccountPolicy { policy: s_pol(&ws), pending: None, seq: 0 }).unwrap();
        money::credit(&mut s, HolderKind::Principal, &S, &cur, 100 * ONE).unwrap();
        let mut held = HeldLists::new();
        let lists = held.insert_lists(DAY, Lists::default()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        let td = TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(DAY), &td).unwrap();
        Chain { s, rules, held, last_ru: 0 }
    }

    fn bytes(&self, x: &Tx, t: u64) -> (Vec<u8>, B32) {
        let n = nonce::expected(&self.s, &x.principal, &address_word(&x.w), 0).unwrap();
        let header = TxHeader {
            rule_version: self.rules.version,
            principal: x.principal,
            key_type: x.by.key_type(),
            key_id: address_word(&x.w),
            nonce: n,
            not_before: t - 1_000,
            expires_at: t + 60_000,
            fee_mode: 3,
            max_fee: 20 * ONE,
            max_work: x.max_work,
            tip_per_ru: x.tip,
            ..TxHeader::default()
        };
        let mut st = SignedTx {
            network_id: NET,
            header,
            op_type: x.op.code(),
            op_version: x.op.version(),
            body: x.op.to_value(),
            signatures: vec![],
        };
        let id = st.tx_id().unwrap();
        let mut cos = x.cos.clone();
        cos.sort_by_key(Key::address);
        let mut g8 = x.g8.clone();
        g8.sort_by_key(|(w, k)| (*w, k.address()));
        st.signatures = std::iter::once(x.by.entry(&id, 0))
            .chain(cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER)))
            .chain(g8.iter().map(|(w, k)| k.entry8(&id, w)))
            .collect();
        (st.encode().unwrap(), id)
    }

    /// Steps 1 to 10 at block time `t` with section 6's fee step; an
    /// executed one's writes applied. The outcome and the txId.
    fn go(&mut self, x: &Tx, t: u64) -> (Out, B32) {
        let (bytes, id) = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return (Out::Refused(r), id),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let fee_rules = FeeRules::v1();
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, signers.fee_allowance, &self.rules);
        let params = Params::new(self.rules.clone());
        let env = Env { block, params: &params, tdh: &self.held, entry_ordinal: &EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step).unwrap() {
            TxOutcome::Executed(e) => {
                assert!(e.ru_used <= x.max_work, "ruUsed {} past maxWork", e.ru_used);
                assert!(!admission_code(&self.rules, &a, e.code), "{:#06x}: a handler's admission code", e.code);
                self.last_ru = e.ru_used;
                self.s.apply(&e.diff).unwrap();
                (Out::Ran(e.code, e.detail), id)
            }
            TxOutcome::Inadmissible(r) => (Out::Refused(r), id),
        }
    }

    fn ok(&mut self, x: &Tx, t: u64) -> B32 {
        match self.go(x, t) {
            (Out::Ran(0, 0), id) => id,
            (other, _) => panic!("not a success: {other:?}"),
        }
    }

    fn run(&mut self, x: &Tx, t: u64) -> Out {
        self.go(x, t).0
    }

    fn proposal(&self, id: &B32) -> Proposal2 {
        match pa_exec::read(&self.s, id).unwrap() {
            Some(StoredProposal::V2(p)) => p,
            other => panic!("no schemaVersion 2 proposal: {other:?}"),
        }
    }

    /// `CoSpend[w]`'s amount as stored.
    fn co_spend(&self, w: &[u8; 20]) -> u128 {
        chain_exec::cosign::co_spend(&self.s, w).unwrap().used
    }
}

/// Whether `code`, executing `a` under `rules`, is an admission code from a
/// proposal handler: none may be.
fn admission_code(rules: &Rules, a: &chain_tx::envelope::Admitted, code: u16) -> bool {
    use chain_tx::ops::code as op;
    rules.proposal_actions()
        && matches!(a.tx.op_type, op::PROPOSAL_CREATE | op::PROPOSAL_APPROVE | op::PROPOSAL_EXECUTE)
        && code != 0
        && codes::is_inadmissible_for(a.tx.op_type, code)
}

/// Identity X, a PERSON, with `w` its one wallet, bound, no policy.
fn bind_x(c: &mut Chain, w: &[u8; 20]) {
    membership::bind(&mut c.s, &X, w, membership::VIA_JOINED, 0, 1, c.rules.ptdh()).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: *w, ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&X), &pr).unwrap();
}

/// A proposal's id from its CREATE's txId.
fn pid(tx_id: &B32) -> B32 {
    ids::object_id(tx_id, 0, ids::kind::PROPOSAL)
}

fn create(account: B32, expires_at: u64, action: Action) -> Op {
    Op::ProposalCreate2(Box::new(ProposalCreate2 { account, expires_at, action, creator_indices: vec![] }))
}

fn approve(id: B32, expires_at: u64, action: Action, act: u8) -> Op {
    Op::ProposalApprove3(Box::new(ProposalApprove3 { proposal_id: id, account: S, action, expires_at, act }))
}

/// A payment of `amount` of the currency to TO.
fn pay(r: &Rules, amount: u128) -> Action {
    Action::Transfer(BalanceTransfer {
        asset_id: cur(r),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    })
}

/// Wallet record bytes `v` as a value of exactly `n` bytes that still
/// decodes as the wallet's record: a waiting change of rules that never
/// comes due, its nodes' arguments as long as it takes. Its `seq`, so its
/// mark, and its rules in force stay its own.
fn decodes_at(v: &[u8], n: usize) -> Vec<u8> {
    let (_, f) = records::decode_value_in(keys::family::ACCOUNT_POLICY, v).unwrap();
    let rec = WalletRecord::from_fields(&f).unwrap();
    let with = |args: &[usize]| {
        let nodes = args
            .iter()
            .map(|&len| PolicyNode { class: class::MONEY, op: node::MEMBER, inputs: vec![], arg: vec![0; len] })
            .collect();
        let policy = WalletPolicy {
            policy: Policy { version: 2, members: vec![], nodes },
            daily_limit: 0,
            recovery_delay_days: 2,
            solo_stop: SOLO_STOP_NONE,
        };
        let pending = WalletPending { kind: PendingPolicy::WEAKENING, policy, applies_at_ms: u64::MAX };
        let long = WalletRecord { pending: Some(pending), ..rec.clone() };
        records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, long.to_fields()).unwrap()
    };
    let bare = with(&[]).len();
    let per_node = with(&[0]).len() - bare;
    let k = (n - bare).div_ceil(per_node + 64);
    let mut left = n - bare - k * per_node;
    let args: Vec<usize> = (0..k)
        .map(|_| {
            let a = left.min(64);
            left -= a;
            a
        })
        .collect();
    let bytes = with(&args);
    assert_eq!(bytes.len(), n, "a record of {n} bytes");
    assert_eq!(wallet::record(&OneValue(&bytes), &[0; 20]).unwrap().map(|r| r.seq), Some(rec.seq), "it decodes");
    bytes
}

/// A view holding one value, at every key.
struct OneValue<'a>(&'a [u8]);

impl StateView for OneValue<'_> {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        Ok(Some(self.0.to_vec()))
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Ok(Vec::new())
    }
}
