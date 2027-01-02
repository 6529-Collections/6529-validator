//! Private combined clock. Every success is signed and charged. Replay the
//! exact request from a StateV2 witness before applying the state change.
#![cfg(feature = "test-clock")]
use chain_econ::fees::FeeResource;
use chain_state::{state::Diff, store::FileStore};
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

fn reopened<R: PartialEq + std::fmt::Debug>(
    state: &State,
    height: u64,
    change: Option<&Diff>,
    expected: Option<&R>,
    replay: impl Fn(&State, bool) -> Option<R>,
) {
    static SERIAL: AtomicUsize = AtomicUsize::new(0);
    let seq = SERIAL.fetch_add(1, Ordering::Relaxed);
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    let dir = root.join(format!("action-replay-{}-{seq}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let seed: Diff = state.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    FileStore::open(&dir).unwrap().commit(height - 1, &seed).unwrap();
    let mut store = FileStore::open(&dir).unwrap();
    assert_eq!(store.state().roots(), state.roots());
    assert_eq!(replay(store.state(), false).as_ref(), expected);
    let (tip, roots) = if let Some(change) = change {
        let prepared = store.state().prepare(change.clone()).unwrap();
        let roots = prepared.roots();
        store.commit_prepared(height, prepared).unwrap();
        (height, roots)
    } else {
        // A refusal before fees consumes neither the height nor the nonce.
        (height - 1, state.roots())
    };
    store.compact().unwrap();
    drop(store);
    let restored = FileStore::open(&dir).unwrap();
    assert_eq!(restored.height(), Some(tip));
    assert_eq!(restored.cut_bytes(), 0);
    assert_eq!(restored.state().roots(), roots);
    assert!(replay(restored.state(), expected.is_some()).is_none());
    assert_eq!(restored.state().roots(), roots);
    drop(restored);
    assert_eq!(dir.canonicalize().unwrap().parent(), Some(root.canonicalize().unwrap().as_path()));
    for entry in fs::read_dir(&dir).unwrap() {
        let e = entry.unwrap();
        assert!(e.file_type().unwrap().is_file());
        fs::remove_file(e.path()).unwrap();
    }
    fs::remove_dir(&dir).unwrap();
}

use chain_exec::{
    fees::{self, BlockFees, FeeRules, FeeStep},
    held_money, money, nonce,
    tdh::HeldLists,
    tx,
    typed::{self, Holding, NftClass, Owned, Resale, Split, Work},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind},
    records,
    state::{Recorder, StateView},
    State,
};
use chain_tx::{
    actions,
    envelope::SignedTx,
    hash::{address_word, Abi, B32, ZERO32},
    header::TxHeader,
    ids, nft_ops as no,
    schema::Value::{self, List as L, Struct as S, Uint as N},
    sig::Native,
    testing::Wallet,
};
const T: u64 = 1_800_000_000_000;
#[path = "action_scenarios/alternatives.rs"]
mod alternatives;
#[path = "action_scenarios/audit.rs"]
mod audit;
#[path = "action_scenarios/authority.rs"]
mod authority;
#[path = "action_scenarios/bridge.rs"]
mod bridge;
#[path = "action_scenarios/classes.rs"]
mod classes;
#[path = "action_scenarios/court.rs"]
mod court;
#[path = "action_scenarios/earlier.rs"]
mod earlier;
#[path = "action_scenarios/earlier_ai.rs"]
mod earlier_ai;
#[path = "action_scenarios/earlier_money.rs"]
mod earlier_money;
#[path = "common/bls.rs"]
mod existing_verifier;
#[path = "action_scenarios/follow.rs"]
mod follow;
#[path = "action_scenarios/fund.rs"]
mod fund;
#[path = "action_scenarios/governance.rs"]
mod governance;
#[path = "action_scenarios/high.rs"]
mod high;
#[path = "action_scenarios/identity.rs"]
mod identity;
#[path = "action_scenarios/machine.rs"]
mod machine;
#[path = "action_scenarios/nft_compat.rs"]
mod nft_compat;
#[path = "action_scenarios/paid_edges.rs"]
mod paid_edges;
#[path = "action_scenarios/public_mint.rs"]
mod public_mint;
#[path = "action_scenarios/rights.rs"]
mod rights;
#[path = "action_scenarios/roles.rs"]
mod roles;
#[path = "action_scenarios/seed.rs"]
mod seed;
#[path = "action_scenarios/timers.rs"]
mod timers;
#[path = "action_scenarios/waves.rs"]
mod waves;
const DAY: u64 = 86_400_000;
#[path = "action_scenarios/markets.rs"]
mod markets;
#[path = "common/action_nfts.rs"]
mod nft_builders;
#[path = "action_scenarios/older_nft.rs"]
mod older_nft;
#[path = "common/action_setup.rs"]
mod opening;
#[path = "action_scenarios/right_end_legacy.rs"]
mod right_end_legacy;
use opening::*;

struct Run {
    p: Params,
    s: State,
    electors: Option<governance::Electors>,
    lists: HeldLists,
    now: u64,
    height: u64,
    paid: [u128; 64],
    person_paid: [u128; 64],
    last_detail: u32,
}

#[derive(Clone, Copy)]
enum Expected {
    Charged(u16),
    Exhausted(u64),
    MissingEvidence,
    Uncharged(chain_tx::codes::Reject),
}

impl From<Option<u16>> for Expected {
    fn from(code: Option<u16>) -> Self {
        code.map_or(Self::MissingEvidence, Self::Charged)
    }
}

impl Run {
    fn new() -> Self {
        Self::with_wallets(10)
    }
    fn with_wallets(n: u8) -> Self {
        static ACTIVE: std::sync::OnceLock<chain_tx::Rules> = std::sync::OnceLock::new();
        let rules = ACTIVE.get_or_init(|| actions::rules(&chain_tx::Rules::v1(actions::NET)));
        Self::with_rules(n, rules.clone())
    }
    fn with_rules(n: u8, rules: chain_tx::Rules) -> Self {
        let p = Params::lone(rules);
        let mut s = State::new();
        opening::people(&mut s, &p, n);
        Self {
            p,
            s,
            electors: None,
            lists: HeldLists::new(),
            now: T,
            height: 100,
            paid: [0; 64],
            person_paid: [0; 64],
            last_detail: 0,
        }
    }
    fn cur(&self) -> B32 {
        self.p.currency_asset
    }
    // Net balance with the measured transaction fee added back for comparison.
    fn cash(&self, i: u8) -> u128 {
        money::balance(&self.s, HolderKind::Address, &addr(i), &self.cur()).unwrap() + self.paid[i as usize]
    }
    fn principal_cash(&self, i: u8) -> u128 {
        money::balance(&self.s, HolderKind::Principal, &person(i), &self.cur()).unwrap() + self.person_paid[i as usize]
    }
    fn holding(&self, work: B32, i: u8) -> Holding {
        typed::get(&self.s, &keys::holding(&work, 1, &addr(i))).unwrap()
    }
    fn create_lot(&mut self, id: B32, i: u8, q: u64) -> B32 {
        opening::lot(&mut self.s, self.p.currency_asset, T, id, i, q)
    }
    fn pay(&mut self, i: u8, code: u16, body: Value) -> B32 {
        self.attempt(i, code, body, 0)
    }
    fn attempt(&mut self, i: u8, code: u16, body: Value, want: u16) -> B32 {
        let address = chain_tx::devnet::row(code).is_some_and(|row| row.wallet);
        let principal = if address { ZERO32 } else { person(i) };
        self.request(i, principal, (code, 1), body, want)
    }
    fn request(&mut self, i: u8, principal: B32, pair: (u16, u16), body: Value, want: u16) -> B32 {
        self.request_using(i, principal, pair, body, Some(want), None)
    }
    // A refusal before charging must leave the original nonce usable.
    fn uncharged(&mut self, i: u8, principal: B32, pair: (u16, u16), body: Value, reject: chain_tx::codes::Reject) {
        let before = self.s.roots();
        let id = self.request_using(i, principal, pair, body, Expected::Uncharged(reject), None);
        assert_eq!(self.s.roots(), before);
        println!(
            "REFUSED|{:04X}|{}|{:04X}|{}|{}",
            pair.0,
            pair.1,
            reject.code,
            reject.detail,
            chain_tx::hash::hex(&id)
        );
    }
    fn request_using(
        &mut self,
        i: u8,
        principal: B32,
        pair: (u16, u16),
        body: Value,
        want: impl Into<Expected>,
        branch: Option<&chain_exec::handlers::standing::follow::Input<'_>>,
    ) -> B32 {
        let want = want.into();
        let limit = match want {
            Expected::Exhausted(limit) => limit,
            _ => self.p.rules.max_tx_work,
        };
        let t = self.signed_with_work(i, principal, pair, body, limit);
        self.submit_signed(i, t, want, branch, chain_tx::codes::Reject::header(chain_tx::codes::NONCE, 7))
    }
    fn signed_request(&self, i: u8, principal: B32, pair: (u16, u16), body: Value) -> SignedTx {
        self.signed_with_work(i, principal, pair, body, self.p.rules.max_tx_work)
    }
    fn signed_with_work(
        &self,
        i: u8,
        principal: B32,
        (code, op_version): (u16, u16),
        body: Value,
        max_work: u64,
    ) -> SignedTx {
        let r = &self.p.rules;
        let key = wallet(i);
        // All members of a shared account spend the same nonce sequence.
        let shared = principal != ZERO32
            && typed::get::<typed::Principal, _>(&self.s, &keys::principal(&principal)).unwrap().kind
                == typed::Principal::SHARED;
        let namespace = if shared { ZERO32 } else { key.key_id() };
        let header = TxHeader {
            rule_version: r.version,
            principal,
            key_type: 1,
            key_id: key.key_id(),
            nonce: nonce::expected(&self.s, &principal, &namespace, 0).unwrap(),
            not_before: self.now - 1000,
            expires_at: self.now + 60_000,
            fee_mode: 3,
            max_fee: 20_000_000_000_000_000_000,
            max_work,
            ..Default::default()
        };
        let mut t = SignedTx { network_id: r.network_id, header, op_type: code, op_version, body, signatures: vec![] };
        let id = t.tx_id().unwrap();
        t.signatures.push(key.entry(&id));
        t
    }
    fn pricing(&self) -> FeeRules {
        FeeRules::new(
            self.p
                .rules
                .fee_resources
                .iter()
                .map(|(id, x)| {
                    (
                        *id,
                        FeeResource {
                            kind: x.kind,
                            section_id: x.section_id,
                            target_per_slot: x.target_per_slot,
                            max_per_block: x.max_per_block,
                            min_base_fee: x.min_base_fee,
                            change_denominator: x.change_denominator,
                        },
                    )
                })
                .collect(),
        )
        .unwrap()
    }
    fn submit_signed(
        &mut self,
        i: u8,
        t: SignedTx,
        want: impl Into<Expected>,
        branch: Option<&chain_exec::handlers::standing::follow::Input<'_>>,
        repeated: chain_tx::codes::Reject,
    ) -> B32 {
        let max_work = t.header.max_work;
        let want = match want.into() {
            Expected::Exhausted(limit) => {
                assert_eq!(max_work, limit);
                Expected::Charged(chain_tx::codes::WORK_EXHAUSTED)
            }
            other => other,
        };
        let r = &self.p.rules;
        let (code, op_version, principal) = (t.op_type, t.op_version, t.header.principal);
        let id = t.tx_id().unwrap();
        let bytes = t.encode().unwrap();
        let block = Block { height: self.height, time_ms: self.now };
        let pricing = self.pricing();
        let block_fees = BlockFees {
            fee_rules: &pricing,
            base_fees: fees::base_fees_of(&self.s, &pricing).unwrap(),
            ru_so_far: 0,
            proposer: (ZERO32, ZERO32),
        };
        let (bp, wp) = pricing.txs_base_fees(&block_fees.base_fees).unwrap();
        let evaluate = |v: &dyn StateView, duplicate: bool| {
            let env = Env { params: &self.p, block, tdh: &self.lists, entry_ordinal: &EntryOrdinal::new() };
            let admission = tx::admit_signed_at(v, &bytes, r, &block, &Native);
            if duplicate
                && matches!(want, Expected::Charged(0))
                && (code, op_version) == (chain_tx::holds::PAYMENT_HOLD, 1)
            {
                use chain_tx::{codes, holds, ops::Op};
                let Some(Op::PaymentHold(o)) = Op::from_value(code, &t.body) else { unreachable!() };
                if o.action == holds::HOLD {
                    // The wallet checks this exact standing hold before the nonce check.
                    let key = wallet(i);
                    let hid = holds::hold_id(&principal, &addr(i), o.op_type, o.op_version.into(), &o.body);
                    let held = chain_exec::holds::held(v, &key.address()).unwrap();
                    let policy =
                        chain_exec::wallet::in_force(v, &key.address(), block.time_ms).unwrap().unwrap().policy;
                    let live = chain_exec::holds::live(held.as_ref(), &holds::stamp(&policy), block.time_ms);
                    assert!(live.iter().any(|h| h.hold_id == hid));
                    // A full list takes precedence over a repeated hold.
                    let reason = if live.len() == holds::MAX_HOLDS { codes::HOLD_FULL } else { codes::HOLD_EXISTS };
                    assert!(matches!(admission, Err(chain_exec::Fail::Rule(e)) if e == codes::Reject::new(reason)));
                    assert_eq!(nonce::expected(v, &principal, &key.key_id(), 0).unwrap(), t.header.nonce + 1);
                    return None;
                }
            }
            let (a, s) = match admission {
                Ok(pair) => pair,
                Err(chain_exec::Fail::Rule(reject)) if matches!(want, Expected::Uncharged(expected) if expected == reject) => {
                    return None
                }
                // A change of signer rights can stop a retry before the nonce check.
                Err(chain_exec::Fail::Rule(reason)) if duplicate && repeated.code != chain_tx::codes::NONCE => {
                    assert_eq!(reason, repeated);
                    return None;
                }
                Err(e) => panic!("{code:04x} admission {e:?}"),
            };
            assert_eq!(a.tx_id, id);
            let step = FeeStep::new(&block_fees, s.fee_allowance, r)
                .at_slot(chain_tx::private_groups::RefSlots::uniform(block.height, u64::from(r.slot_ms)));
            let out = match (branch, &self.electors) {
                (Some(input), _) => {
                    assert!(matches!(
                        tx::execute_charged(v, &env, &a, &s.cosigners, &step),
                        Ok(TxOutcome::Inadmissible(_))
                    ));
                    tx::execute_follow(v, &env, &a, &s.cosigners, &step, input)
                }
                (None, None) => tx::execute_charged(v, &env, &a, &s.cosigners, &step),
                (None, Some(rows)) => tx::execute_charged_in(v, &env, rows, &a, &s.cosigners, &[], &step),
            };
            if duplicate {
                assert_eq!(out.unwrap(), TxOutcome::Inadmissible(repeated));
                return None;
            }
            if let Expected::Uncharged(reject) = want {
                assert_eq!(out.unwrap(), TxOutcome::Inadmissible(reject), "{code:04x}");
                return None;
            }
            let Expected::Charged(want) = want else {
                assert!(
                    matches!(
                        out,
                        Err(chain_exec::ExecError::Invariant("missing or mismatched retained store evidence"))
                    ),
                    "{out:?}"
                );
                return None;
            };
            let out = out.unwrap_or_else(|e| panic!("{code:04x} execute {e:?}"));
            let TxOutcome::Executed(x) = out else { panic!("{code:04x} {out:?}") };
            assert_eq!(x.code, want, "{code:04x} returned {:04x}, detail {:08x}", x.code, x.detail);
            let charge = x.fee.as_ref().unwrap();
            assert_eq!(charge.charge, bp * bytes.len() as u128 + wp * u128::from(x.ru_used));
            assert_eq!(charge.charge + charge.refund, step.terms().unwrap().reserve());
            assert!(x.ru_used <= max_work);
            if want == chain_tx::codes::WORK_EXHAUSTED {
                assert_eq!(x.ru_used, max_work);
            }
            if want != 0 {
                assert_eq!(x.handler_bytes, 0);
            }
            Some(x)
        };
        let rec = Recorder::new(&self.s);
        let result = evaluate(&rec, false);
        let mut touched = rec.keys();
        if let Some(out) = &result {
            touched.extend(out.diff.keys().cloned());
        }
        let (app, registration) = self.s.roots();
        let mut witness =
            State::decode_witness(&self.s.witness(&touched).encode_witness(), &app, &registration).unwrap();
        assert_eq!(evaluate(&witness, false), result, "{code:04x} witness");
        if !matches!(want, Expected::MissingEvidence) {
            reopened(&self.s, self.height, result.as_ref().map(|v| &v.diff), result.as_ref(), |state, duplicate| {
                evaluate(state, duplicate)
            });
        }
        let Expected::Charged(want) = want else {
            assert!(result.is_none());
            if matches!(want, Expected::MissingEvidence) {
                assert_eq!(code, actions::FOLLOW);
            }
            return id;
        };
        let out = result.expect("a charged transaction must execute");
        self.last_detail = out.detail;
        let charge = out.fee.unwrap().charge;
        let pool = |s: &State| money::balance(s, HolderKind::System, &fees::fee_pool(), &r.currency_asset).unwrap();
        let before = pool(&self.s);
        // Keep the synthetic pre-state needed for wallet review. Some
        // requests need a group record, an approval gate or a fee allowance
        // to reproduce the wallet's choices. A repeated id can have a
        // different pre-state, so pair each context with its own request.
        let context = (std::env::var("CAPTURE_SYNTHETIC_ACTIONS").as_deref() == Ok("1")).then(|| {
            static CLOCK: std::sync::OnceLock<chain_tx::schedule::Schedule> = std::sync::OnceLock::new();
            let clock = CLOCK.get_or_init(|| actions::calendar(&chain_tx::Rules::v1(actions::NET)));
            let mandate;
            let (base, profile) = if t.network_id == actions::NET {
                let entry = clock.entries().iter().find(|e| e.rule_version == r.version).unwrap();
                let profile = if r.nft_limits.is_some() {
                    assert!(actions::active(r));
                    "nft-limits"
                } else if r.approvals_contract == [0; 20] {
                    "trial"
                } else {
                    "approvals"
                };
                (clock.rules_at(entry.activation_slot).unwrap(), profile)
            } else if let Some(agent) = actions::agent_grants::profile(r) {
                use actions::agent_grants::Profile;
                assert_eq!(t.network_id, r.network_id);
                let name = match agent {
                    Profile::Bids => "bids",
                    Profile::Paid => "tickets",
                };
                (r, name)
            } else if actions::active(r) && r.actions_since_ms != 0 && t.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1
            {
                static FIRST: std::sync::OnceLock<chain_tx::schedule::Schedule> = std::sync::OnceLock::new();
                let ordinary = FIRST.get_or_init(authority::first_chain_calendar).rules_at(u64::MAX).unwrap();
                let (base, tag) = if r.actions_since_ms == ordinary.actions_since_ms {
                    // Cleanup scenarios use the additional handle row before the
                    // synthetic switch. Keep the earlier action captures on 20.
                    static CLEANUP: std::sync::OnceLock<chain_tx::schedule::Schedule> = std::sync::OnceLock::new();
                    let current = if r.level_handles() {
                        CLEANUP.get_or_init(authority::first_chain_with_handles).rules_at(u64::MAX).unwrap()
                    } else {
                        ordinary
                    };
                    assert_eq!(r.version, current.version);
                    (current, "first-chain")
                } else {
                    static RELEASE: std::sync::OnceLock<chain_tx::schedule::Schedule> = std::sync::OnceLock::new();
                    let release = RELEASE.get_or_init(|| {
                        use chain_tx::schedule::{decode_schedule_file, Schedule};
                        let bytes = include_bytes!("../../chain-node/release/schedule.bin");
                        let rows = decode_schedule_file(bytes).unwrap();
                        let clock = Schedule::new(rows[..20].to_vec(), chain_tx::ids::NETWORK_ID_CHAIN_1);
                        assert!(clock.check().is_empty());
                        clock
                    });
                    (release.rules_at(u64::MAX).unwrap(), "registered-bridge")
                };
                assert_eq!(r.ops, base.ops);
                assert_eq!(r.actions_since_ms, base.actions_since_ms);
                (base, tag)
            } else {
                assert_eq!(t.network_id, chain_tx::ids::NETWORK_ID_CHAIN_1);
                mandate = opening::mandate_rules(r.version);
                assert_eq!(r.ops, mandate.ops);
                (&mandate, "mandate")
            };
            let changes = r
                .params()
                .into_iter()
                .filter(|(k, v)| base.param(*k).as_ref() != Some(v))
                .map(|(k, v)| format!("{k}={}", hex(&v)))
                .collect::<Vec<_>>()
                .join(",");
            // For the first policy the wallet lists all bound signers.
            // Execution can stop earlier, before reading that list. Do
            // not add wallet-only reads to the execution witness.
            let mut inputs = touched.clone();
            if code == 0x0105 && principal != ZERO32 {
                let pr = typed::get::<typed::Principal, _>(&self.s, &keys::principal(&principal)).unwrap();
                inputs.extend((0..pr.wallets).map(|i| keys::bound_at(&principal, i)));
            }
            let records = inputs
                .iter()
                .filter_map(|k| self.s.get(k).unwrap().map(|v| format!("{}={}", hex(k), hex(&v))))
                .collect::<Vec<_>>()
                .join(",");
            format!("CONTEXT|{}|{}|{}|{changes}|{records}|{profile}", hex(&id), block.height, r.version)
        });
        self.s.apply(&out.diff).unwrap();
        witness.apply(&out.diff).unwrap();
        assert_eq!(pool(&self.s), before + charge);
        assert_eq!(witness.roots(), self.s.roots());
        let totals = if principal == ZERO32 { &mut self.paid } else { &mut self.person_paid };
        totals[i as usize] += charge;
        self.height += 1;
        let (a, b) = self.s.roots();
        use chain_tx::hash::hex;
        // The ordinary clock has no approvals contract. Keep the facts
        // from the alternate profile identifiable even without raw bytes.
        if r.approvals_contract != [0; 20] {
            assert_eq!(r.approvals_contract, chain_tx::approvals::APPROVALS_CONTRACT);
            assert!(chain_tx::approvals::gate_open(r));
            println!(
                "APPROVALS_PROFILE|{code:04X}|{op_version}|{want:04X}|{}|{}|{}|{}|{}",
                hex(&id),
                block.height,
                r.version,
                hex(&r.approvals_contract),
                r.approval_facts_until
            );
        }
        println!(
            "ROOT|{code:04X}|{want:04X}|{}|{}|{}|{}|{}|{}|{}|{}",
            hex(&id),
            block.height,
            hex(&app),
            hex(&registration),
            hex(&a),
            hex(&b),
            touched.len(),
            out.diff.len()
        );
        println!("SEEN|{code:04X}|{op_version}|{want:04X}|{}|{charge}|{}", hex(&id), block.height);
        println!("RUN|{code:04X}|{want:04X}|{}|{}|{}|{charge}", bytes.len(), out.ru_used, out.handler_bytes);
        // Only the wallet readback test needs the synthetic signed items.
        if let Some(context) = context {
            println!(
                "{context}\nSIGNED|{}|{}|{want}|{}|{}|{charge}|{}",
                hex(&bytes),
                hex(&id),
                out.detail,
                out.ru_used,
                block.time_ms
            );
        }
        id
    }

    fn listing(&mut self, kind: u128, end: u64) -> B32 {
        let tag = self.create_lot(W, 1, 2);
        let id = self.pay(
            1,
            0x1422,
            S(vec![N(kind), b(W), N(1), N(0), N(2), N(100), b(self.cur()), N(0), N(end.into()), fee(), b(tag), N(0)]),
        );
        ids::object_id(&id, 0, if kind == 3 { 0x1725 } else { 0x1721 })
    }
}

#[test]
fn outbid_returns_the_first_bid_and_delivers_once() {
    let mut x = Run::new();
    let id = x.listing(1, T + 900_000);
    x.now += 700_000;
    x.pay(2, 0x1423, S(vec![b(id), N(100), fee()]));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 200);
    x.attempt(4, 0x1424, S(vec![b(id)]), 0x3437);
    x.attempt(1, 0x1423, S(vec![b(id), N(111), fee()]), chain_tx::codes::SELF_FILL);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 200);
    x.pay(3, 0x1423, S(vec![b(id), N(110), fee()]));
    assert_eq!(x.cash(2), BAL);
    x.now = T + 1_300_000;
    x.attempt(2, 0x1423, S(vec![b(id), N(121), fee()]), 0x3437);
    assert_eq!(x.cash(2), BAL);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 220);
    x.pay(4, 0x1424, S(vec![b(id)]));
    assert_eq!(x.cash(1), BAL + 198);
    assert_eq!(x.cash(3), BAL - 220);
    assert_eq!(x.cash(5), BAL + 22);
    assert_eq!(x.holding(W, 3).quantity, 2);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}

#[test]
fn sealed_opening_and_final_settlement() {
    let mut x = Run::new();
    let end = T + DAY;
    let id = x.listing(3, end);
    let salt = [4; 32];
    let digest = Abi::tagged("6529.NftSealedBid.v1")
        .bytes32(&id)
        .bytes32(&addr(2))
        .uint(120)
        .bytes32(&ZERO32)
        .uint(0)
        .uint(0)
        .bytes32(&salt)
        .hash();
    x.now += 500;
    x.pay(2, 0x1428, S(vec![b(id), b(digest), N(500)]));
    let reveal = |salt| S(vec![b(id), b(addr(2)), N(120), fee(), b(salt)]);
    x.now = end - 1;
    x.attempt(2, 0x1429, reveal(salt), 0x3441);
    x.now = end;
    x.attempt(3, 0x1428, S(vec![b(id), b(digest), N(500)]), 0x3441);
    assert_eq!(x.cash(3), BAL);
    x.pay(2, 0x1429, reveal(salt));
    x.attempt(2, 0x1429, reveal(salt), 0x100c);
    x.now = end + DAY - 1;
    x.attempt(4, 0x142a, S(vec![b(id), L(vec![])]), 0x3441);
    assert_eq!(x.cash(1), BAL);
    x.now = end + DAY;
    x.pay(4, 0x142a, S(vec![b(id), L(vec![])]));
    assert_eq!(x.cash(2), BAL - 240);
    assert_eq!(x.cash(1), BAL + 216);
    assert_eq!(x.cash(5), BAL + 24);
    assert_eq!(x.holding(W, 2).quantity, 2);
}
