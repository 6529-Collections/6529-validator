//! A wallet with rules is no fee mode 2 sponsor from rule version 12
//! (`Rules::mode2_no_rules`, `chain_tx::sponsor::open_mode2_no_rules`),
//! from signed bytes to state, through section 6's fee step as the pool and
//! the block run each transaction (`tx::execute_charged`), and through an
//! API draft's step 9 (`fees::sponsor::draft_checks`).
//!
//! A mode-2 approval is one key's signature by the sponsor's address, and
//! the sponsor's own rules never check it: under rule version 11 a wallet
//! whose rules protect its money still pays any transaction's fee and tip
//! on its key alone. From rule version 12 step 9 refuses a mode-2
//! transaction whose sponsor's address has an `AccountPolicy`, whatever
//! the record holds, 0x0306 naming header field 12, inadmissible and free.
//! The check reads the record for presence alone: charged at the absent
//! price, bound at the present one. The rule set here is the wallet rules'
//! row with both sponsor modes open; rule version 12's is the same with the
//! refusal opened.

use chain_exec::fees::{self, BlockFees, FeeRules, FeeStep, Sponsor};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, IdentityImport, PendingPolicy};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_exec::{money, nonce, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{StateScan, StateWrite};
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_SPONSOR};
use chain_tx::ops::{code, BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::sponsor::{flags, member, FeeSponsorSet};
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{WalletPolicy, WALLET_POLICY_VALUE_MAX_BYTES};
use chain_tx::wave_ops::Member;

const NET: B32 = [0x6d; 32];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
/// A transfer's recipient, which no wallet here holds.
const X: [u8; 20] = [0x5e; 20];
const BASE: [(u8, u128); 2] = [(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
const MAX_WORK: u64 = 3_000_000;

/// Rule version 11's fee sponsors over the wallet rules: the shared
/// accounts row with the passkeys and the wallet rules, both sponsor modes
/// open with their entry's values.
fn rv11() -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    chain_tx::wallet_rules::open(&mut d);
    r.define(&d);
    chain_tx::sponsor::opened(r, true)
}

/// Rule version 12's: rule version 11's with the refusal of a mode-2
/// sponsor with rules.
fn rv12() -> Rules {
    rv11().with_mode2_no_rules()
}

/// The sponsor whose wallet has rules: a MetaMask key protected on 6529.
fn sponsor() -> Wallet {
    Wallet::from_seed(b"mode 2 sponsor rules: the protected sponsor")
}

/// The sponsor's second key, which its MONEY rule needs beside its own.
fn backup() -> Wallet {
    Wallet::from_seed(b"mode 2 sponsor rules: the sponsor's backup")
}

/// A sponsor whose wallet has no rules.
fn plain() -> Wallet {
    Wallet::from_seed(b"mode 2 sponsor rules: a sponsor with no rules")
}

/// The beneficiary: a wallet with no rules and no identity.
fn b() -> Wallet {
    Wallet::from_seed(b"mode 2 sponsor rules: the beneficiary")
}

fn cur() -> B32 {
    static CUR: std::sync::OnceLock<B32> = std::sync::OnceLock::new();
    *CUR.get_or_init(|| rv11().currency_asset)
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

fn all(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ALL, inputs.to_vec(), vec![])
}

/// The sponsor's rules: its own key and the backup; MONEY, POLICY and STOP
/// need both, RECOVERY the backup, EVERYDAY its own key up to 100 a day.
fn sponsor_rules() -> WalletPolicy {
    let member = |w: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) };
    WalletPolicy::from_rules(
        vec![member(&sponsor()), member(&backup())],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(1)]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(0), m(1), all(&[0, 1])]),
        ],
        100 * ONE,
        7,
    )
}

/// The identity import done; the sponsor, its backup, the plain sponsor
/// and the beneficiary 100 each; the sponsor's rules at its address.
fn world() -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    for w in [sponsor(), backup(), plain(), b()] {
        money::credit(&mut s, HolderKind::Address, &address_word(&w.address()), &cur(), 100 * ONE).unwrap();
    }
    wallet::put(&mut s, &sponsor().address(), &WalletRecord::first(sponsor_rules()), false).unwrap();
    s
}

/// The key of the sponsor's AccountPolicy.
fn record_key() -> Vec<u8> {
    wallet::key(&sponsor().address())
}

/// A value at the sponsor's AccountPolicy that doesn't decode: the
/// family's two bytes, then bytes no record has.
fn undecodable() -> Vec<u8> {
    let mut v = keys::family::ACCOUNT_POLICY.to_be_bytes().to_vec();
    v.extend_from_slice(&[0x00, 0x02, 0xff, 0xff, 0xff]);
    v
}

/// A value at the sponsor's AccountPolicy longer than any wallet's record
/// can be, as long as the state takes.
fn oversized() -> Vec<u8> {
    let mut v = keys::family::ACCOUNT_POLICY.to_be_bytes().to_vec();
    v.resize(chain_state::records::MAX_VALUE, 0xff);
    assert!(v.len() as u64 > WALLET_POLICY_VALUE_MAX_BYTES);
    v
}

/// The world with `value` at the sponsor's AccountPolicy in place of its
/// rules.
fn planted(value: Vec<u8>) -> State {
    let mut s = world();
    s.set(&record_key(), value).unwrap();
    assert!(wallet::record(&s, &sponsor().address()).is_err(), "a record no reader decodes");
    s
}

/// The world with a change waiting on the sponsor's rules: a weaker policy
/// that applies in 7 days.
fn waiting() -> State {
    let mut s = world();
    let change = WalletPending { kind: PendingPolicy::WEAKENING, policy: sponsor_rules(), applies_at_ms: T0 + 7 * DAY };
    let rec = WalletRecord { pending: Some(change), ..WalletRecord::first(sponsor_rules()) };
    wallet::put(&mut s, &sponsor().address(), &rec, false).unwrap();
    assert!(wallet::record(&s, &sponsor().address()).unwrap().is_some_and(|r| r.pending.is_some()));
    s
}

/// The sponsor's other records: one no reader decodes, one longer than a
/// wallet's record can be, and its rules with a change waiting.
fn other_records() -> [(&'static str, State); 3] {
    [("undecodable", planted(undecodable())), ("oversized", planted(oversized())), ("a change waiting", waiting())]
}

/// The transaction's header and how it is signed.
struct Tx {
    signer: Wallet,
    /// Co-signers, each a ROLE_COSIGNER entry after the sponsor's.
    cos: Vec<Wallet>,
    op: Op,
    fee_mode: u8,
    sponsor_ref: B32,
    /// Fee mode 2's approver, who signs SponsorApproval(txId, maxFee).
    approver: Option<Wallet>,
    max_work: u64,
    at: u64,
}

fn tx_of(signer: Wallet, op: Op) -> Tx {
    Tx { signer, cos: vec![], op, fee_mode: 3, sponsor_ref: ZERO32, approver: None, max_work: MAX_WORK, at: T0 + 1_000 }
}

/// The beneficiary's transfer of 1 to X, its fee paid in mode 3.
fn mode3() -> Tx {
    tx_of(b(), send(ONE))
}

/// The same transfer, its fee paid by sponsor `s` in mode 2.
fn mode2(s: &Wallet) -> Tx {
    Tx { fee_mode: 2, sponsor_ref: s.key_id(), approver: Some(s.clone()), ..mode3() }
}

/// The same transfer, its fee paid by allowance `id` in mode 1.
fn mode1(id: B32) -> Tx {
    Tx { fee_mode: 1, sponsor_ref: id, ..mode3() }
}

fn send(amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&X),
        memo: ZERO32,
    })
}

fn bytes(s: &State, t: &Tx) -> Vec<u8> {
    let h = TxHeader {
        rule_version: 1,
        key_type: 1,
        key_id: t.signer.key_id(),
        nonce: nonce::expected(s, &ZERO32, &t.signer.key_id(), 0).unwrap(),
        not_before: t.at - 1_000,
        expires_at: t.at + 60_000,
        fee_mode: t.fee_mode,
        sponsor_ref: t.sponsor_ref,
        max_fee: 10 * ONE,
        max_work: t.max_work,
        ..TxHeader::default()
    };
    let max_fee = h.max_fee;
    let mut tx = SignedTx {
        network_id: NET,
        header: h,
        op_type: t.op.code(),
        op_version: 1,
        body: t.op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut cos = t.cos.clone();
    cos.sort_by_key(Wallet::address);
    let approval = t.approver.as_ref().map(|a| {
        let digest = chain_tx::sponsor::approval_digest(&NET, &id, max_fee);
        SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: a.sign(&digest).to_vec(), proof: vec![] }
    });
    tx.signatures = std::iter::once(t.signer.entry(&id))
        .chain(approval)
        .chain(cos.iter().map(|k| SigEntry { role: ROLE_COSIGNER, ..k.entry(&id) }))
        .collect();
    tx.encode().unwrap()
}

fn block_fees(fee_rules: &FeeRules) -> BlockFees<'_> {
    BlockFees { fee_rules, base_fees: BASE.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) }
}

/// Steps 1 to 10 under `r` at the transaction's time, through section 6's
/// fee step, as the pool and the block run it; nothing is applied. A
/// refusal at steps 1 to 8 is `Err`.
fn run(s: &State, r: &Rules, t: &Tx) -> Result<TxOutcome, Reject> {
    let raw = bytes(s, t);
    let block = Block { height: 9, time_ms: t.at };
    let (a, signers) = match tx::admit_signed_at(s, &raw, r, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Err(e),
        Err(Fail::Stop(e)) => panic!("stopped at admission: {e:?}"),
    };
    let fee_rules = FeeRules::v1();
    let fees = block_fees(&fee_rules);
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    Ok(tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap())
}

/// What an API draft's step 9 makes of the transaction under `r`
/// (`fees::sponsor::draft_checks`, over the signer's key address): the
/// sponsor it resolved, or its refusal.
fn drafted(s: &State, r: &Rules, t: &Tx) -> Result<Option<Sponsor>, Reject> {
    let raw = bytes(s, t);
    let a = chain_tx::envelope::admit(&raw, r).unwrap();
    let fee_rules = FeeRules::v1();
    let block = block_fees(&fee_rules);
    let signed: Vec<[u8; 20]> = std::iter::once(t.signer.address()).chain(t.cos.iter().map(Wallet::address)).collect();
    match fees::sponsor::draft_checks(s, &a, &block, r, t.max_work, &signed, &[], t.at) {
        Ok(sp) => Ok(sp),
        Err(Fail::Rule(e)) => Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    }
}

fn executed(out: Result<TxOutcome, Reject>) -> Executed {
    match out {
        Ok(TxOutcome::Executed(e)) => e,
        other => panic!("not executed: {other:?}"),
    }
}

fn refusal(out: Result<TxOutcome, Reject>) -> Reject {
    match out {
        Ok(TxOutcome::Inadmissible(r)) | Err(r) => r,
        Ok(TxOutcome::Executed(e)) => panic!("executed: 0x{:04X}", e.code),
    }
}

fn balance(s: &State, w: &Wallet) -> u128 {
    money::balance(s, HolderKind::Address, &address_word(&w.address()), &cur()).unwrap()
}

/// Step 9's refusal of a mode-2 sponsor with rules.
fn sponsor_invalid() -> Reject {
    Reject::header(codes::SPONSOR_INVALID, 12)
}

/// Under rule version 11 a sponsor with rules pays a mode-2 fee on its key
/// alone, as before: its record, readable or not, is never read, so the
/// transaction's receipt and writes are those of the same sponsor with no
/// record, and the state after is the same but for the record.
#[test]
fn under_rule_version_11_a_sponsor_with_rules_pays_in_mode_2_as_before() {
    let r = rv11();
    let with = world();
    let mut without = world();
    without.delete(&record_key()).unwrap();
    let t = mode2(&sponsor());
    let bare = executed(run(&without, &r, &t));
    assert_eq!(bare.code, codes::OK);
    let e = executed(run(&with, &r, &t));
    assert_eq!(e, bare, "the same receipt and writes");
    assert_eq!(drafted(&with, &r, &t), Ok(Some(Sponsor::Address(sponsor().address()))));
    for (what, s) in other_records() {
        assert_eq!(executed(run(&s, &r, &t)), bare, "{what}: the record is never read");
        assert_eq!(drafted(&s, &r, &t), Ok(Some(Sponsor::Address(sponsor().address()))), "{what}");
    }
    let mut after = with.copy_full();
    after.apply(&e.diff).unwrap();
    let mut bare_after = without.copy_full();
    bare_after.apply(&bare.diff).unwrap();
    wallet::put(&mut bare_after, &sponsor().address(), &WalletRecord::first(sponsor_rules()), false).unwrap();
    assert_eq!(after.roots(), bare_after.roots(), "the same state root, the record aside");
    // The sponsor's key alone moved its money: the fee left its address.
    let charge = e.fee.expect("charged").charge;
    assert!(charge > 0);
    assert_eq!(balance(&after, &sponsor()), 100 * ONE - charge);
    assert_eq!(balance(&after, &b()), 99 * ONE, "the beneficiary pays the amount alone");
}

/// From rule version 12 the same transaction is refused at step 9, 0x0306
/// naming header field 12: inadmissible, which carries no writes, so
/// nothing moves, nothing is charged and its nonce stays unused. The API
/// draft refuses it the same way.
#[test]
fn from_rule_version_12_a_sponsor_with_rules_is_refused_in_mode_2_and_nothing_moves() {
    let s = world();
    let t = mode2(&sponsor());
    assert_eq!(run(&s, &rv12(), &t), Ok(TxOutcome::Inadmissible(sponsor_invalid())));
    assert_eq!(drafted(&s, &rv12(), &t), Err(sponsor_invalid()));
    // The same signed bytes run under rule version 11: the refusal is rule
    // version 12's alone.
    assert_eq!(executed(run(&s, &rv11(), &t)).code, codes::OK);
}

/// The refusal fails closed: the sponsor's record is read for presence
/// alone, so a record `s` holds in place of its rules in force refuses as
/// they do, 0x0306 and not a reader's own code, in the block and the API
/// draft alike.
fn refused_at_12(s: &State) {
    let t = mode2(&sponsor());
    assert_eq!(run(s, &rv12(), &t), Ok(TxOutcome::Inadmissible(sponsor_invalid())));
    assert_eq!(drafted(s, &rv12(), &t), Err(sponsor_invalid()));
}

/// A sponsor record no reader decodes refuses from rule version 12.
#[test]
fn from_rule_version_12_an_undecodable_sponsor_record_refuses() {
    refused_at_12(&planted(undecodable()));
}

/// A sponsor record longer than any wallet's record can be refuses from
/// rule version 12.
#[test]
fn from_rule_version_12_an_oversized_sponsor_record_refuses() {
    refused_at_12(&planted(oversized()));
}

/// Sponsor rules with a weaker change waiting refuse from rule version 12,
/// as rules in force do.
#[test]
fn from_rule_version_12_sponsor_rules_with_a_change_waiting_refuse() {
    refused_at_12(&waiting());
}

/// A sponsor with no rules still pays in mode 2 from rule version 12: the
/// fee leaves its address and the beneficiary pays the amount alone.
#[test]
fn from_rule_version_12_a_sponsor_with_no_rules_still_pays_in_mode_2() {
    let r = rv12();
    let mut s = world();
    let t = mode2(&plain());
    assert_eq!(drafted(&s, &r, &t), Ok(Some(Sponsor::Address(plain().address()))));
    let e = executed(run(&s, &r, &t));
    assert_eq!(e.code, codes::OK);
    s.apply(&e.diff).unwrap();
    let charge = e.fee.expect("charged").charge;
    assert!(charge > 0);
    assert_eq!((balance(&s, &plain()), balance(&s, &b())), (100 * ONE - charge, 99 * ONE));
}

/// The least maxWork step 9 admits for the transaction `mk` makes under
/// `r`: below it 0x1009, inadmissible.
fn least(s: &State, r: &Rules, mk: &dyn Fn(u64) -> Tx) -> u64 {
    let (mut lo, mut hi) = (1u64, MAX_WORK);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match run(s, r, &mk(mid)) {
            Ok(TxOutcome::Executed(_)) => hi = mid,
            Ok(TxOutcome::Inadmissible(e)) | Err(e) => {
                assert_eq!(e.code, codes::WORK_EXHAUSTED, "maxWork {mid}");
                lo = mid + 1;
            }
        }
    }
    lo
}

/// Mode 2's `sponsorWork` over the same transfer in mode 3: 7,400 charged
/// and in the bound under rule version 11; from rule version 12 the read
/// of the sponsor's AccountPolicy adds 2,400 to the charge (absent, as it
/// is for every transaction that runs) and 3,700 to the bound (present),
/// 9,800 and 11,100. The sponsor's first Receivable and its signature's
/// sigWork are as before.
#[test]
fn from_rule_version_12_mode_2_is_charged_9800_and_bound_11100() {
    let s = world();
    for (r, charged, bound) in [(rv11(), 7_400, 7_400), (rv12(), 9_800, 11_100)] {
        let at = format!("the refusal {}", if r.mode2_no_rules() { "open" } else { "closed" });
        assert_eq!(fees::sponsor::work(2, &r), charged, "{at}");
        let per_byte = u64::from(r.state_ru_per_byte);
        assert_eq!(fees::sponsor::bound(2, &r), bound + 90 * per_byte, "{at}");
        let e3 = executed(run(&s, &r, &mode3()));
        let e2 = executed(run(&s, &r, &mode2(&plain())));
        assert_eq!(e2.op_work - e3.op_work, charged, "{at}");
        assert_eq!(e2.envelope_bytes - e3.envelope_bytes, 90, "{at}: the sponsor's first Receivable");
        let sig = chain_tx::work::SECP256K1_SIG_WORK;
        assert_eq!(e2.ru_used - e3.ru_used, charged + sig + 90 * per_byte, "{at}");
        let l3 = least(&s, &r, &|w| Tx { max_work: w, ..mode3() });
        let l2 = least(&s, &r, &|w| Tx { max_work: w, ..mode2(&plain()) });
        assert_eq!(l2 - l3, bound + sig + 90 * per_byte, "{at}");
    }
    // Modes 1 and 3 add nothing for it.
    for mode in [1, 3] {
        assert_eq!(fees::sponsor::work(mode, &rv12()), fees::sponsor::work(mode, &rv11()), "fee mode {mode}");
        assert_eq!(fees::sponsor::bound(mode, &rv12()), fees::sponsor::bound(mode, &rv11()), "fee mode {mode}");
    }
}

/// From rule version 12 a wallet with rules sponsors in fee mode 1: its
/// rules govern the FEE_SPONSOR_SET that funds the allowance (MONEY: its own
/// key alone is short of the rule, with its backup's it is set), and the
/// beneficiary's transfer then runs on the allowance, the block and the
/// API draft agreeing.
#[test]
fn from_rule_version_12_a_sponsor_with_rules_still_pays_through_an_allowance_its_rules_govern() {
    let r = rv12();
    let mut s = world();
    let body = FeeSponsorSet {
        beneficiaries: vec![Member { kind: member::ADDRESS, value: address_word(&b().address()) }],
        ops: vec![code::BALANCE_TRANSFER],
        per_action_cap: 10 * ONE,
        per_beneficiary_cap: 0,
        total_cap: 10 * ONE,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 10 * ONE,
        flags: flags::COVERS_FAILURES,
        expires_at: T0 + 30 * DAY,
    };
    let set = Tx { at: T0 + 500, ..tx_of(sponsor(), Op::FeeSponsorSet(Box::new(body))) };
    assert_eq!(refusal(run(&s, &r, &set)), Reject::signatures(codes::SIGNER_THRESHOLD, 0), "its own key alone");
    let e = executed(run(&s, &r, &Tx { cos: vec![backup()], ..set }));
    assert_eq!(e.code, codes::OK, "with its backup's signature");
    s.apply(&e.diff).unwrap();
    let rows = s.range(&keys::family::SPONSOR_ALLOWANCE.to_be_bytes(), None, usize::MAX).unwrap();
    let id: B32 = rows.last().map(|(k, _)| k[2..34].try_into().unwrap()).expect("an allowance");
    let sponsor_after_set = balance(&s, &sponsor());
    let t = mode1(id);
    assert!(matches!(drafted(&s, &r, &t), Ok(Some(Sponsor::Allowance { .. }))));
    let e = executed(run(&s, &r, &t));
    assert_eq!(e.code, codes::OK);
    s.apply(&e.diff).unwrap();
    assert_eq!(balance(&s, &b()), 99 * ONE, "the beneficiary pays the amount alone");
    assert_eq!(balance(&s, &sponsor()), sponsor_after_set, "the allowance pays, not the sponsor's address");
}
