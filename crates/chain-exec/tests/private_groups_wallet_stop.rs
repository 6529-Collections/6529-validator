//! Private groups' backup stop from signed bytes to state (1.29,
//! "Who signs under a policy" and "Safety transactions are never
//! starved"; vectors-private-groups.json's `walletReserve.stops`): the
//! paying wallet W holds the default personal policy (EVERYDAY P, MONEY
//! ALL [P, B], POLICY ALL [P, ANY [B, R]], RECOVERY ANY [B, R], STOP ANY
//! [B, ALL [P, R]], R a helper) and is locked, and W's daily fee allowance
//! is spent. Through admission (steps 1 to 8, the member's signature for
//! W), step 9 and the handler:
//! - B alone on lane 8 stops p's group, a cap-0 PRIVATE_GROUP_PAYER_SET:
//!   the revoke exception's class, B meeting STOP on lane 8, and the stop
//!   counting against neither allowance, so it runs, is charged to W, and
//!   leaves FeeSpend[W] as it was;
//! - the same stop again, the cap already 0, is no stop: counted, 0x0214;
//! - P alone on lane 8 meets no POLICY, RECOVERY or STOP: 0x0212 naming
//!   header field 6.
//!
//! The rule set is row 9's preview (the passkeys, the shared accounts and
//! the wallet rules) with `mls_devices::open` and `private_groups::open`
//! over its definition, as rule version 18 composes them.

use chain_econ::fees::{FeeResource, FeeRules};
use chain_exec::fees::{BlockFees, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AddressBinding, BoundAt, FeeSpend, IdentityImport, Principal, PrivateGroup, Wave, WavesImport,
};
use chain_exec::wallet::{self as wallet_state, WalletRecord};
use chain_exec::{tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::private_groups::{self as pg, PrivateGroupPayerSet, RefSlots};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{Lock, WalletPolicy};
use chain_tx::wave_ops::wave;

const NETWORK: B32 = [0x67; 32];
/// The identity, the group's payer.
const P: B32 = [0xa1; 32];
/// The paying wallet, bound to P, with a policy.
const W: [u8; 20] = [0xa7; 20];
const G: B32 = [0x47; 32];
const WAVE: B32 = [0x77; 32];
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;

/// W's members: the phone P, the backup B and the helper R.
fn phone() -> Wallet {
    Wallet::from_seed(b"chain-exec rv17 stop phone")
}
fn backup() -> Wallet {
    Wallet::from_seed(b"chain-exec rv17 stop backup")
}
fn helper() -> Wallet {
    Wallet::from_seed(b"chain-exec rv17 stop helper")
}

/// Row 9's rule set with the devices and the private groups.
fn rules() -> Rules {
    let mut r = Rules::row9_preview(NETWORK);
    let mut d = Definition::of(&r);
    chain_tx::mls_devices::open(&mut d);
    pg::open(&mut d);
    r.define(&d);
    r
}

/// The fee resources of `r`, as the fee step reads them (6.2).
fn fee_rules_of(r: &Rules) -> FeeRules {
    let resources = r
        .fee_resources
        .iter()
        .map(|(id, x)| {
            let res = FeeResource {
                kind: x.kind,
                section_id: x.section_id,
                target_per_slot: x.target_per_slot,
                max_per_block: x.max_per_block,
                min_base_fee: x.min_base_fee,
                change_denominator: x.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).unwrap()
}

/// The default personal policy over the three members' keys.
fn policy() -> WalletPolicy {
    let member = |w: &Wallet, kind: u8| PolicyMember { kind, id: address_word(&w.address()) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let all = |inputs: &[u8]| PolicyNode::new(node::ALL, inputs.to_vec(), vec![]);
    let any = |inputs: &[u8]| PolicyNode::new(node::ANY, inputs.to_vec(), vec![]);
    WalletPolicy::from_rules(
        vec![member(&phone(), MEMBER_WALLET), member(&backup(), MEMBER_WALLET), member(&helper(), MEMBER_HELPER)],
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

/// P with W its one bound wallet; W's policy locked by B, W holding 100
/// of the currency and its fee allowance spent for the day; P's group G,
/// ACTIVE, its wave OPEN, P its payer and W its payerWallet, its cap one of
/// the currency; both imports completed.
fn genesis(r: &Rules) -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    let p = Principal { kind: 1, status: 1, anchor: W, wallets: 1, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    let b = AddressBinding { principal_id: P, via: 1, index: 0, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&W), &b).unwrap();
    typed::put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: W }).unwrap();
    let mut rec = WalletRecord::first(policy());
    let lock = Lock { locker: backup().address(), confirmed: false, since_ms: T0 - 60_000, lapse_at_ms: T0 + DAY_MS };
    rec.locks.lock = Some(lock);
    wallet_state::put(&mut s, &W, &rec, false).unwrap();
    let cur = r.currency_asset;
    chain_exec::money::credit(&mut s, HolderKind::Address, &address_word(&W), &cur, 100 * ONE).unwrap();
    let day = u32::try_from(T0 / DAY_MS).unwrap();
    let spent = FeeSpend { day, spent: r.policy_fee_per_day };
    typed::put(&mut s, &keys::fee_spend(&address_word(&W)), &spent).unwrap();
    typed::put(&mut s, &keys::wave(&WAVE), &Wave { controller: P, status: wave::OPEN, ..Wave::default() }).unwrap();
    let group = PrivateGroup {
        wave_id: WAVE,
        epoch: 1,
        top_epoch: 1,
        key_source: pg::EXPORTER,
        payer: P,
        payer_wallet: W,
        pay_until_ms: T0 + 30 * DAY_MS,
        cap_asset: cur,
        day_cap: ONE,
        status: pg::ACTIVE,
        ..PrivateGroup::default()
    };
    typed::put(&mut s, &keys::private_group(&G), &group).unwrap();
    s
}

/// The stop, a cap-0 PRIVATE_GROUP_PAYER_SET of G, for P by W on lane 8
/// at `nonce`, signed by W's member `by`.
fn stop(r: &Rules, by: &Wallet, nonce: u64) -> Vec<u8> {
    let op = Op::PrivateGroupPayerSet(PrivateGroupPayerSet { g: G, day_cap: 0, pay_until_ms: 0 });
    let h = TxHeader {
        rule_version: r.version,
        principal: P,
        key_type: 1,
        key_id: address_word(&W),
        nonce_lane: 8,
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: r.fee_modes[0],
        max_fee: 10 * ONE,
        max_work: r.max_tx_work,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![by.entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 10 as a block runs them, with section 6's fee step: the
/// outcome, or the refusal at admission or step 9.
fn run(s: &State, r: &Rules, bytes: &[u8]) -> Result<Executed, Reject> {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (a, signers) = match tx::admit_signed_at(s, bytes, r, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let fee_rules = fee_rules_of(r);
    let fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: fee_rules.first_base_fees(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, signers.fee_allowance, r).at_slot(RefSlots::uniform(9, u64::from(r.slot_ms)));
    match tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(e) => Err(e),
    }
}

#[test]
fn the_backups_stop_runs_with_ws_allowance_spent_and_only_once() {
    let r = rules();
    assert!(r.wallet_policies() && r.private_groups(), "row 9's wallet rules with the private groups");
    assert!(r.policy_fee_per_day > 0);
    let mut s = genesis(&r);
    let w_word = address_word(&W);
    let spent = |s: &State| chain_exec::fees::spent_today(s, &w_word, T0 + 1_000).unwrap();
    let held = |s: &State| chain_exec::money::balance(s, HolderKind::Address, &w_word, &r.currency_asset).unwrap();
    assert_eq!(spent(&s), r.policy_fee_per_day, "W's allowance spent");
    // B alone, W locked, lane 8: the stop runs, charged to W, uncounted.
    let e = run(&s, &r, &stop(&r, &backup(), 0)).expect("the backup's stop is admitted");
    assert_eq!((e.code, e.detail), (0, 0), "the handler ran");
    let charge = e.fee.expect("charged").charge;
    assert!(charge > 0);
    s.apply(&e.diff).unwrap();
    let group = typed::get::<PrivateGroup, _>(&s, &keys::private_group(&G)).unwrap();
    assert_eq!((group.day_cap, group.payer_wallet), (0, W), "the group's spending stopped");
    assert_eq!(held(&s), 100 * ONE - charge, "W paid");
    assert_eq!(spent(&s), r.policy_fee_per_day, "counted against no allowance");
    // The same stop again: the cap is 0, so no stop; counted, and W's
    // allowance is spent.
    assert_eq!(run(&s, &r, &stop(&r, &backup(), 1)).err(), Some(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    // P alone on lane 8 meets no POLICY, RECOVERY or STOP.
    assert_eq!(run(&s, &r, &stop(&r, &phone(), 1)).err(), Some(Reject::header(codes::SIGNER_THRESHOLD, 6)));
}
