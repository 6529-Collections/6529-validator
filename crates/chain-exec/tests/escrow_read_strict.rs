//! The Escrow a wallet's class reads, from signed bytes to state (P61 1.29
//! "Records and work", "An Escrow that can't be read"; 1.33; proposed for
//! rule version 18, `chain_tx::escrow_record`), on the wallet rules' rule
//! set with the strict reading of W's own records and escrow opened: with
//! the strict Escrow read opened as rule version 18's define opens it
//! (`escrow_record::opened`), and without it. Co-signing's read of the
//! same Escrow is tests/rv17_cosign.rs's.
//!
//! Wallet W has rules, W alone for every class. The class of its
//! ESCROW_FUND, ESCROW_REFUND and ESCROW_CANCEL reads the Escrow its
//! `escrowId` names. Each case runs on admission's path and on the block's
//! from step 9 for a caller that admits another way, on the same state:
//! - from rule version 18, an Escrow that doesn't decode, in each of the
//!   four shapes state can hold (the Escrow family at schemaVersion 2, two
//!   fields, cut short and a byte after its end), refuses each of the
//!   three, 0x0219, free, nothing written, and the next transaction runs;
//!   a readable or an absent Escrow reads as before, one whose `status` is
//!   6 included, and so does a CHANNEL_CLOSE_COOP's Channel;
//! - a value whose first two bytes aren't the Escrow's family, another
//!   family's record among them, or that is shorter than 4 bytes never
//!   reaches a read: state refuses it at the write (CHAIN-SPEC 4.1,
//!   chain-state's `check_entry`), on the state and through an overlay;
//! - where that Escrow meets another refusal, for W's fund on behalf of an
//!   identity, both paths give one code: the import running 0x210D, the
//!   identity HELD 0x2109, W's EverydaySpend cut short too 0x0219 (the
//!   Escrow is read first). The refusal is at the start of W's checks, and
//!   the meter's read of the same Escrow at its start never refuses;
//! - with rule version 17's champions opened too, their signer rule comes
//!   before W's checks: K, a champion's wallet, co-signing W's fund, refund
//!   or cancel at principal zero is 0x3152 naming K's entry with the Escrow
//!   cut short or readable, and another wallet in K's place gives 0x0219;
//! - V, a wallet with no rules, has a class that reads no Escrow: from
//!   rule version 18 each escrow handler's first check fails 0x1002, field
//!   1, on such an Escrow, charged, with the code, detail, ruUsed and fee
//!   of an absent one, the Escrow and its held balance unchanged, and the
//!   next transaction runs (1.33);
//! - before rule version 18 such an Escrow stops the block on both paths,
//!   for W's three operations and V's four, as it shipped.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, IdentityImport, Principal};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{held_money, membership, money, tx, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::records::{self, AccessError};
use chain_state::state::{StateError, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, SignedTx};
use chain_tx::escrow::{EscrowCancel, EscrowFund, EscrowRefund, EscrowRelease};
use chain_tx::escrow_record;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_record;
use chain_tx::wallet_rules::{self as wr, WalletPolicy};

const NET: B32 = [0x7b; 32];
const T0: u64 = 1_800_000_000_000;
const SLOT: u64 = 30_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const TO: [u8; 20] = [0x98; 20];
/// The Escrow the three operations name.
const ID: B32 = [0xe5; 32];
/// The identity W acts for in the one-code cases.
const P: B32 = [0x5a; 32];

fn w_key() -> Wallet {
    Wallet::from_seed(b"escrow read: the wallet")
}

/// Another wallet, with no rules: its payment is the next transaction.
fn v_key() -> Wallet {
    Wallet::from_seed(b"escrow read: another wallet")
}

/// W's co-signer in the champions' case: a champion's wallet where marked.
fn k_key() -> Wallet {
    Wallet::from_seed(b"escrow read: a co-signer")
}

/// The wallet rules' rule set with the strict reading of W's own records
/// and escrow opened; with the strict Escrow read too when `strict`, as
/// rule version 18 opens it.
fn rules(strict: bool) -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    wallet_record::open(&mut d);
    r.define(&d);
    let r = chain_tx::escrow::opened(r, false);
    let r = if strict { escrow_record::opened(r) } else { r };
    assert!(r.wallet_record_strict);
    assert_eq!(r.escrow_read_strict, strict);
    r
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// W alone, for every class it pays or changes rules by.
fn policy() -> WalletPolicy {
    let w = PolicyMember { kind: MEMBER_WALLET, id: address_word(&w_key().address()) };
    WalletPolicy::from_rules(
        vec![w],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)]), (class::EVERYDAY, vec![m(0)])],
        100 * ONE,
        7,
    )
}

/// An Escrow in `currency` that W created, controls and gets back.
fn escrow(currency: B32) -> typed::Escrow {
    let w = w_key().address();
    typed::Escrow {
        template: 1,
        funder: w,
        controller_kind: 2,
        controller: address_word(&w),
        asset_id: currency,
        target: 10 * ONE,
        status: 1,
        deadline: T0 + 30 * DAY,
        refund_to: w,
        ..typed::Escrow::default()
    }
}

/// `escrow`'s value, whole: it decodes as an Escrow record.
fn escrow_whole(currency: B32) -> Vec<u8> {
    let fields = typed::Record::to_fields(&escrow(currency));
    records::encode_value(<typed::Escrow as typed::Record>::FAMILY, fields).unwrap()
}

/// `escrow`'s value cut short: it doesn't decode as an Escrow record.
fn escrow_cut(currency: B32) -> Vec<u8> {
    let whole = escrow_whole(currency);
    whole[..whole.len() - 5].to_vec()
}

/// The four shapes of a value at the Escrow's key that state can hold and
/// that doesn't decode as an Escrow record (P61 1.29, "An Escrow that
/// can't be read"): its header is family 0x0B01 at a schemaVersion other
/// than 1, or the CE fields after it aren't the record's fourteen with no
/// byte after them. A value whose first two bytes aren't the key's family,
/// another family's record among them, or that is shorter than 4 bytes
/// can't be stored at the key at all (CHAIN-SPEC 4.1), so no read meets
/// it; `a_value_without_the_escrow_family_or_under_4_bytes_never_reaches_a_read`
/// pins that.
fn shapes(currency: B32) -> [(&'static str, Vec<u8>); 4] {
    let whole = escrow_whole(currency);
    let mut version_2 = whole.clone();
    version_2[2..4].copy_from_slice(&2u16.to_be_bytes());
    // The header, then `template` (2 bytes) and `funder` (20): two of the
    // fourteen fields.
    let two = whole[..4 + 2 + 20].to_vec();
    let mut after = whole;
    after.push(0);
    [
        ("the Escrow family at schemaVersion 2", version_2),
        ("two fields", two),
        ("cut short", escrow_cut(currency)),
        ("a byte after its end", after),
    ]
}

/// The three operations whose class reads the Escrow.
fn escrow_ops() -> [(&'static str, Op); 3] {
    [
        ("ESCROW_FUND", Op::EscrowFund(EscrowFund { escrow_id: ID, amount: ONE })),
        ("ESCROW_REFUND", Op::EscrowRefund(EscrowRefund { escrow_id: ID })),
        ("ESCROW_CANCEL", Op::EscrowCancel(EscrowCancel { escrow_id: ID })),
    ]
}

/// The four operations whose handler reads the Escrow at its first check
/// (1.33).
fn handler_ops() -> [(&'static str, Op); 4] {
    [
        ("ESCROW_FUND", Op::EscrowFund(EscrowFund { escrow_id: ID, amount: ONE })),
        ("ESCROW_RELEASE", Op::EscrowRelease(EscrowRelease { escrow_id: ID })),
        ("ESCROW_REFUND", Op::EscrowRefund(EscrowRefund { escrow_id: ID })),
        ("ESCROW_CANCEL", Op::EscrowCancel(EscrowCancel { escrow_id: ID })),
    ]
}

/// `op` signed by wallet key `by` for `principal` at block time `t`, its
/// keyId `by`'s own word.
fn signed(by: &Wallet, principal: B32, op: &Op, nonce: u64, t: u64) -> Vec<u8> {
    cosigned(by, None, principal, op, nonce, t)
}

/// `signed`, with `co`'s entry after `by`'s as a co-signer where given.
fn cosigned(by: &Wallet, co: Option<&Wallet>, principal: B32, op: &Op, nonce: u64, t: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: address_word(&by.address()),
        nonce,
        not_before: t - 1_000,
        expires_at: t + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let co = co.map(|k| SigEntry { role: ROLE_COSIGNER, ..k.entry(&id) });
    tx.signatures = std::iter::once(by.entry(&id)).chain(co).collect();
    tx.encode().unwrap()
}

/// What one transaction came to.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    /// Executed: its code, its detail and `ruUsed`.
    Ran(u16, u32, u64),
    /// Inadmissible: free, nothing written.
    Refused(Reject),
    /// The block stopped.
    Stopped(ExecError),
}

/// W, with its rules, and V, both funded with 1,000 of the currency, the
/// identity import done.
struct World {
    s: State,
    rules: Rules,
}

impl World {
    fn new(strict: bool) -> World {
        World::on(rules(strict))
    }

    /// The same world under rule set `rules`.
    fn on(rules: Rules) -> World {
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        for k in [w_key(), v_key()] {
            money::credit(&mut s, HolderKind::Address, &address_word(&k.address()), &rules.currency_asset, 1_000 * ONE)
                .unwrap();
        }
        let fields = WalletRecord::first(policy()).to_fields();
        let v = records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, fields).unwrap();
        s.set(&wallet::key(&w_key().address()), v).unwrap();
        World { s, rules }
    }

    /// `escrow_cut`'s value at the Escrow's key.
    fn plant_cut_escrow(&mut self) {
        self.plant(escrow_cut(self.rules.currency_asset));
    }

    /// `value` at the Escrow's key, as it is.
    fn plant(&mut self, value: Vec<u8>) {
        self.s.set(&keys::escrow(&ID), value).unwrap();
    }

    /// `plant`, with 10 of the currency held at the Escrow (`held_money`),
    /// as a funded escrow holds it.
    fn plant_held(&mut self, value: Vec<u8>) {
        self.plant(value);
        money::credit(&mut self.s, held_money::KIND, &ID, &self.rules.currency_asset, 10 * ONE).unwrap();
    }

    /// The value at the Escrow's key and the balance held at it.
    fn escrow_and_held(&self) -> (Option<Vec<u8>>, u128) {
        let v = chain_state::state::StateView::get(&self.s, &keys::escrow(&ID)).unwrap();
        (v, held_money::held(&self.s, &ID, &self.rules.currency_asset).unwrap())
    }

    /// Identity P, active and funded, W bound to it and P with no rules of
    /// its own: W acts for P as its one bound wallet.
    fn identity(&mut self) {
        let w = w_key().address();
        let pr = Principal { kind: 1, status: Principal::ACTIVE, anchor: w, ..Principal::default() };
        typed::put(&mut self.s, &keys::principal(&P), &pr).unwrap();
        membership::bind(&mut self.s, &P, &w, membership::VIA_JOINED, 0, 1, self.rules.ptdh()).unwrap();
        money::credit(&mut self.s, HolderKind::Principal, &P, &self.rules.currency_asset, 1_000 * ONE).unwrap();
    }

    /// Admission's path in block `height` at time `t`, through the fee
    /// step, as a block runs it: admission, then `execute_charged`. An
    /// executed one's writes are applied.
    fn block(&mut self, bytes: &[u8], height: u64, t: u64) -> Out {
        let block = Block { height, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Out::Refused(r),
            Err(Fail::Stop(e)) => return Out::Stopped(e),
        };
        self.step_9(&a, signers.fee_allowance, &signers.cosigners, block)
    }

    /// Step 9 on, for a caller that admits another way: steps 1 to 6
    /// alone (`envelope::admit`), then `execute_charged`.
    fn admitted_elsewhere(&mut self, bytes: &[u8], height: u64, t: u64) -> Out {
        self.handed_on(bytes, height, t, &[])
    }

    /// `admitted_elsewhere`, with the co-signers' addresses that caller's
    /// step 8 verified handed on, in list order.
    fn handed_on(&mut self, bytes: &[u8], height: u64, t: u64, cosigners: &[[u8; 20]]) -> Out {
        let a = envelope::admit(bytes, &self.rules).expect("steps 1 to 6");
        self.step_9(&a, false, cosigners, Block { height, time_ms: t })
    }

    fn step_9(&mut self, a: &envelope::Admitted, allowance: bool, cosigners: &[[u8; 20]], block: Block) -> Out {
        let fee_rules = FeeRules::v1();
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, allowance, &self.rules);
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, a, cosigners, &step) {
            Ok(TxOutcome::Executed(e)) => {
                self.s.apply(&e.diff).unwrap();
                Out::Ran(e.code, e.detail, e.ru_used)
            }
            Ok(TxOutcome::Inadmissible(r)) => Out::Refused(r),
            Err(e) => Out::Stopped(e),
        }
    }

    fn balance(&self, k: &Wallet) -> u128 {
        money::balance(&self.s, HolderKind::Address, &address_word(&k.address()), &self.rules.currency_asset).unwrap()
    }

    /// Whether `k`'s first nonce namespace at principal zero has been used.
    fn nonce_used(&self, k: &Wallet) -> bool {
        records::exists(&self.s, &keys::nonce(&ZERO32, &address_word(&k.address()), 0)).unwrap()
    }

    /// V's payment of 1 to TO from its address account.
    fn v_pays(&self, nonce: u64, t: u64) -> Vec<u8> {
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: self.rules.currency_asset,
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&TO),
            memo: ZERO32,
        });
        signed(&v_key(), ZERO32, &op, nonce, t)
    }
}

fn unreadable() -> Reject {
    let r = wallet_record::unreadable();
    assert_eq!(r, Reject::new(codes::WALLET_POLICY_UNREADABLE));
    r
}

/// A one-code case: its name, the other refusal it plants, and the code
/// both paths give.
type OneCode = (&'static str, fn(&mut World), Reject);

/// No other refusal: the Escrow's alone.
fn nothing_else(_: &mut World) {}

/// Identity P HELD (CHAIN-SPEC 5.7).
fn held(w: &mut World) {
    let mut pr = typed::get::<Principal, _>(&w.s, &keys::principal(&P)).unwrap();
    pr.status = Principal::HELD;
    typed::put(&mut w.s, &keys::principal(&P), &pr).unwrap();
}

/// The identity import under way (P61 1.14).
fn import_running(w: &mut World) {
    let running = IdentityImport { file_hash: [1; 32], count: 3, next: 1, start_ms: 0, done_height: 0 };
    typed::put(&mut w.s, &keys::identity_import(), &running).unwrap();
}

/// W's EverydaySpend a value that doesn't decode as one.
fn bucket_cut(w: &mut World) {
    let garbage = vec![0x01, 0x31, 0x00, 0x01, 0xff, 0xff];
    w.s.set(&keys::everyday_spend(&address_word(&w_key().address())), garbage).unwrap();
}

#[test]
fn from_rule_version_18_an_escrow_that_does_not_decode_refuses_the_wallet_s_fund_refund_and_cancel_free() {
    let currency = rules(true).currency_asset;
    for (name, op) in escrow_ops() {
        for (shape, value) in shapes(currency) {
            let mut w = World::new(true);
            w.plant(value);
            let roots = w.s.roots();
            let before = w.balance(&w_key());
            let mine = signed(&w_key(), ZERO32, &op, 0, T0);
            // At the start of W's checks, on admission's path and from step
            // 9: nothing metered, nothing written.
            assert_eq!(w.block(&mine, 9, T0), Out::Refused(unreadable()), "{name}, {shape}");
            assert_eq!(w.admitted_elsewhere(&mine, 9, T0), Out::Refused(unreadable()), "{name}, {shape}");
            assert_eq!(w.s.roots(), roots, "{name}, {shape}: no state change");
            assert!(!w.nonce_used(&w_key()), "{name}, {shape}: W's nonce untouched");
            assert_eq!(w.balance(&w_key()), before, "{name}, {shape}: free");
            // The block goes on: V's payment runs.
            let next = T0 + SLOT;
            let theirs = w.block(&w.v_pays(0, next), 10, next);
            assert!(matches!(theirs, Out::Ran(codes::OK, _, _)), "{name}, {shape}: {theirs:?}");
            assert!(w.nonce_used(&v_key()), "{name}, {shape}: V's payment ran");
        }
    }
}

#[test]
fn under_rule_version_18_a_readable_or_absent_escrow_reads_as_before() {
    // W's three operations with the Escrow readable, its refundTo W and
    // another address, and with it absent. The facts W's class reads are
    // the ones its class needs, the same under rule version 18 as the read
    // rule version 11 shipped: the asset, whether refundTo is W (EVERYDAY
    // or MONEY for a refund or a cancel), or absent (MONEY). The outcome,
    // code and ruUsed, and the state after are the same as before it. An
    // Escrow whose `status` is 6, a number outside its list, decodes (1.29,
    // "An Escrow that can't be read") and reads as its asset and refundTo
    // say.
    let me = w_key().address();
    let states = [
        ("refundTo W", Some((me, 1))),
        ("refundTo another", Some((TO, 1))),
        ("status 6", Some((me, 6))),
        ("absent", None),
    ];
    for (name, op) in escrow_ops() {
        for (what, refund_to) in states {
            let run = |strict: bool| {
                let mut w = World::new(strict);
                let currency = w.rules.currency_asset;
                let want = match refund_to {
                    Some((to, status)) => {
                        let e = typed::Escrow { refund_to: to, status, ..escrow(currency) };
                        typed::put(&mut w.s, &keys::escrow(&ID), &e).unwrap();
                        wr::EscrowRead::Found(wr::EscrowFacts { asset_id: currency, refund_to_wallet: to == me })
                    }
                    None => wr::EscrowRead::Absent,
                };
                let facts = wallet::escrow_facts_in(&w.s, &w.rules, &op, &me);
                assert_eq!(facts.as_ref().ok(), Some(&want), "{name}, {what}, strict {strict}");
                assert_eq!(wallet::escrow_facts_shipped(&w.s, &op, &me).unwrap(), want, "{name}, {what}");
                let mine = signed(&w_key(), ZERO32, &op, 0, T0);
                let out = w.block(&mine, 9, T0);
                (out, w.s.roots())
            };
            let (now, before) = (run(true), run(false));
            assert!(matches!(now.0, Out::Ran(..)), "{name}, {what}: {:?}", now.0);
            assert_eq!(now, before, "{name}, {what}");
        }
    }
}

#[test]
fn under_rule_version_18_a_channel_close_reads_its_channel_as_before() {
    // CHANNEL_CLOSE_COOP's class reads the Channel its `channelId` names
    // (rule version 15, `wr::escrow_read`), never an Escrow: under rule
    // version 18 its facts are the ones the read rule version 15 shipped
    // gives, whether W is the Channel's provider, for a Channel whose
    // provider is W, one whose provider is another and an absent one. An
    // Escrow cut short at the same id changes nothing.
    use chain_tx::ai_channels::ChannelCloseCoop;
    let me = w_key().address();
    let id: B32 = [0xc4; 32];
    let close = Op::ChannelCloseCoop(ChannelCloseCoop {
        channel_id: id,
        final_paid: ONE,
        payer_sig: vec![],
        provider_sig: vec![],
        valid_until: T0 + DAY,
    });
    let providers = [("W the provider", Some(me)), ("another the provider", Some(TO)), ("absent", None)];
    for (what, provider) in providers {
        let mut w = World::new(true);
        let want = match provider {
            Some(p) => {
                let ch = typed::Channel {
                    payer: address_word(&v_key().address()),
                    provider: address_word(&p),
                    asset_id: w.rules.currency_asset,
                    deposited: ONE,
                    ..typed::Channel::default()
                };
                typed::put(&mut w.s, &keys::channel(&id), &ch).unwrap();
                wr::EscrowRead::Channel { provider_is_wallet: p == me }
            }
            None => wr::EscrowRead::Absent,
        };
        let v = escrow_cut(w.rules.currency_asset);
        w.s.set(&keys::escrow(&id), v).unwrap();
        assert_eq!(wallet::escrow_facts_shipped(&w.s, &close, &me).unwrap(), want, "{what}");
        assert_eq!(wallet::escrow_facts_in(&w.s, &w.rules, &close, &me).ok(), Some(want), "{what}");
    }
}

#[test]
fn admission_and_the_block_give_one_code_where_the_escrow_meets_another_refusal() {
    // W funds the Escrow for identity P, W its one bound wallet, the Escrow
    // cut short. The refusal is at the start of W's checks, after the
    // gates and the identity checks, and the meter's read of the same
    // Escrow at its start never refuses: each case gives one code on
    // admission's path and from step 9. With W's EverydaySpend cut short
    // too, both reads would refuse 0x0219 with no detail, so that case
    // shows one code and no stop, not which read refused: the order is by
    // data, since W's class needs the Escrow before its EverydaySpend is
    // read.
    let fund = Op::EscrowFund(EscrowFund { escrow_id: ID, amount: ONE });
    let cases: [OneCode; 4] = [
        ("the Escrow alone", nothing_else, unreadable()),
        ("the identity HELD", held, Reject::new(codes::IDENTITY_HELD)),
        ("the import running", import_running, Reject::new(codes::IMPORT_RUNNING)),
        ("W's EverydaySpend cut short too", bucket_cut, unreadable()),
    ];
    for (name, edit, want) in cases {
        let mut w = World::new(true);
        assert!(w.rules.import_gate(), "the import's gate applies");
        w.identity();
        w.plant_cut_escrow();
        edit(&mut w);
        let mine = signed(&w_key(), P, &fund, 0, T0);
        let roots = w.s.roots();
        assert_eq!(w.block(&mine, 9, T0), Out::Refused(want), "{name}: admission's path");
        assert_eq!(w.admitted_elsewhere(&mine, 9, T0), Out::Refused(want), "{name}: from step 9");
        assert_eq!(w.s.roots(), roots, "{name}: no state change");
    }
}

#[test]
fn the_champions_signer_rule_comes_before_the_escrow_s_refusal() {
    // Rule version 17's champions opened beside the strict Escrow read. W
    // funds, refunds or cancels the Escrow at principal zero, K co-signing.
    // The champions' signer rule is the first of the wallet signers'
    // checks, before W's own, at whose start the Escrow is read (1.29, "An
    // Escrow that can't be read", "Its place"): with K a champion's wallet
    // both paths give 0x3152 naming K's entry, item 2, with the Escrow cut
    // short as with it readable. With another wallet in K's place the same
    // Escrow gives 0x0219, so a read of it before the signer rule would give
    // 0x0219 where this order gives 0x3152.
    let rules = chain_tx::champions::opened(rules(true));
    assert!(rules.champions() && rules.escrow_read_strict);
    let k = k_key();
    let signer = Reject::signatures(codes::CHAMPION_SIGNER, 2);
    let cases = [
        ("K a champion's wallet, the Escrow cut short", true, true, signer),
        ("K a champion's wallet, the Escrow readable", true, false, signer),
        ("K another wallet, the Escrow cut short", false, true, unreadable()),
    ];
    for (op_name, op) in escrow_ops() {
        for (name, marked, cut, want) in cases {
            let mut w = World::on(rules.clone());
            if marked {
                chain_exec::champions::mark_wallet(&mut w.s, &k.address()).unwrap();
            }
            if cut {
                w.plant_cut_escrow();
            } else {
                let currency = w.rules.currency_asset;
                typed::put(&mut w.s, &keys::escrow(&ID), &escrow(currency)).unwrap();
            }
            let mine = cosigned(&w_key(), Some(&k), ZERO32, &op, 0, T0);
            let roots = w.s.roots();
            assert_eq!(w.block(&mine, 9, T0), Out::Refused(want), "{op_name}, {name}: admission's path");
            let elsewhere = w.handed_on(&mine, 9, T0, &[k.address()]);
            assert_eq!(elsewhere, Out::Refused(want), "{op_name}, {name}: from step 9");
            assert_eq!(w.s.roots(), roots, "{op_name}, {name}: no state change");
        }
    }
}

#[test]
fn a_value_without_the_escrow_family_or_under_4_bytes_never_reaches_a_read() {
    // CHAIN-SPEC 4.1: a state value begins with its key's family, so a
    // proof can show it. State refuses at the write, ValueFamily, a value
    // at the Escrow's key whose first two bytes aren't family 0x0B01 or
    // that is shorter than 4 bytes, on the state and through an overlay,
    // where a block's writes go. The key stays absent, so no read of it,
    // step 9's, co-signing's, a handler's or ESCROW_END's, meets such a
    // value, and `shapes` holds the ones a read can meet: state stores
    // each as it is.
    let currency = rules(true).currency_asset;
    let whole = escrow_whole(currency);
    let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
    let fields = typed::Record::to_fields(&done);
    let other = records::encode_value(<IdentityImport as typed::Record>::FAMILY, fields).unwrap();
    let mut renamed = whole.clone();
    renamed[..2].copy_from_slice(&other[..2]);
    let refused = [
        ("another family's record", other),
        ("the Escrow's fields under another family", renamed),
        ("the header's first 3 bytes", whole[..3].to_vec()),
        ("the family alone", whole[..2].to_vec()),
        ("one byte", whole[..1].to_vec()),
    ];
    let k = keys::escrow(&ID);
    for (what, value) in refused {
        let mut s = State::new();
        assert_eq!(s.set(&k, value.clone()), Err(StateError::ValueFamily), "{what}");
        assert_eq!(chain_state::state::StateView::get(&s, &k), Ok(None), "{what}: the Escrow stays absent");
        let mut o = Overlay::new(&s);
        assert_eq!(o.set(&k, value), Err(StateError::ValueFamily), "{what}: through an overlay");
        assert_eq!(chain_state::state::StateView::get(&o, &k), Ok(None), "{what}: through an overlay");
    }
    for (shape, value) in shapes(currency) {
        let mut s = State::new();
        assert_eq!(s.set(&k, value.clone()), Ok(()), "{shape}");
        assert_eq!(chain_state::state::StateView::get(&s, &k), Ok(Some(value)), "{shape}");
    }
}

#[test]
fn before_rule_version_18_an_escrow_that_does_not_decode_stops_the_block() {
    // As rule versions 11 to 17 shipped: W's three operations with the
    // Escrow in each of the four shapes stop the block on admission's path
    // and from step 9, where the meter's read at its start stops it.
    let currency = rules(false).currency_asset;
    for (name, op) in escrow_ops() {
        for (shape, value) in shapes(currency) {
            let mut w = World::new(false);
            w.plant(value);
            let mine = signed(&w_key(), ZERO32, &op, 0, T0);
            for out in [w.block(&mine, 9, T0), w.admitted_elsewhere(&mine, 9, T0)] {
                let stopped = matches!(out, Out::Stopped(ExecError::State(AccessError::Record(_))));
                assert!(stopped, "{name}, {shape}: {out:?}");
            }
        }
    }
}

#[test]
fn from_rule_version_18_each_escrow_handler_fails_0x1002_charged_where_the_escrow_does_not_decode() {
    // V, a wallet with no rules, sends each of the four at principal zero.
    // V's class reads no Escrow, so the handler's first check reads it
    // (1.33): one that doesn't decode, in each of the four shapes, fails
    // 0x1002 naming field 1, as an absent one does, a handler's failure,
    // charged, V's nonce used: the same code, detail, ruUsed and fee as an
    // absent Escrow. The value at the Escrow's key and the balance held at
    // it stay as they were, and the next transaction runs. Each case on
    // admission's path and from step 9.
    let currency = rules(true).currency_asset;
    let want = Reject::field(codes::NOT_FOUND, 1, 0);
    for (name, op) in handler_ops() {
        for (shape, value) in shapes(currency) {
            for elsewhere in [false, true] {
                let path = if elsewhere { "from step 9" } else { "admission's path" };
                let case = format!("{name}, {shape}, {path}");
                let mut w = World::new(true);
                w.plant_held(value.clone());
                let (escrow_before, held_before) = w.escrow_and_held();
                assert_eq!(held_before, 10 * ONE, "{case}");
                let before = w.balance(&v_key());
                let theirs = signed(&v_key(), ZERO32, &op, 0, T0);
                let out = if elsewhere { w.admitted_elsewhere(&theirs, 9, T0) } else { w.block(&theirs, 9, T0) };
                assert!(matches!(out, Out::Ran(c, d, _) if c == want.code && d == want.detail), "{case}: {out:?}");
                assert!(w.nonce_used(&v_key()), "{case}: V's nonce used");
                assert!(w.balance(&v_key()) < before, "{case}: charged");
                // The same code, detail, ruUsed and fee as an absent Escrow:
                // the same bytes in a world with nothing at the Escrow's key.
                let mut a = World::new(true);
                let gone = if elsewhere { a.admitted_elsewhere(&theirs, 9, T0) } else { a.block(&theirs, 9, T0) };
                assert_eq!(out, gone, "{case}: the same code, detail and ruUsed as an absent Escrow");
                assert_eq!(w.balance(&v_key()), a.balance(&v_key()), "{case}: the same fee as an absent Escrow");
                assert_eq!(w.escrow_and_held(), (escrow_before, held_before), "{case}: the Escrow and its money stay");
                // The block goes on: V's next transaction, a payment, runs.
                let next = T0 + SLOT;
                let then = w.block(&w.v_pays(1, next), 10, next);
                assert!(matches!(then, Out::Ran(codes::OK, _, _)), "{case}: {then:?}");
            }
        }
    }
}

#[test]
fn before_rule_version_18_each_escrow_handler_stops_the_block_where_the_escrow_does_not_decode() {
    // As rule versions 11 to 17 shipped: V's four operations, with the
    // Escrow in each of the four shapes, stop the block at the handler's
    // read on admission's path and from step 9.
    let currency = rules(false).currency_asset;
    for (name, op) in handler_ops() {
        for (shape, value) in shapes(currency) {
            let mut w = World::new(false);
            w.plant_held(value);
            let theirs = signed(&v_key(), ZERO32, &op, 0, T0);
            for out in [w.block(&theirs, 9, T0), w.admitted_elsewhere(&theirs, 9, T0)] {
                let stopped = matches!(out, Out::Stopped(ExecError::State(AccessError::Record(_))));
                assert!(stopped, "{name}, {shape}: {out:?}");
            }
        }
    }
}
