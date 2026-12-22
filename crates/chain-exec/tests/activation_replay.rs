//! Compare a running executor with the state a later reader can reproduce.
//!
//! Each row uses the parameter builders and a synthetic clock. There
//! is no network traffic. Zero-filled entries are structural fixtures for the
//! parser and the charged execution step. They give no signing authority.

use chain_econ::fees::{FeeResource, FeeRules};
use chain_exec::{
    fees::{self, BlockFees, FeeStep},
    money, nonce,
    params::DAY_MS,
    tdh::HeldLists,
    tx,
    typed::{self, AddressBinding, BoundAt, FeeShares, IdentityImport, Principal},
    Block, EntryOrdinal, Env, EpochClock, Executed, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind as Holder},
    records,
    state::{Diff, StateView},
    store::FileStore,
    State,
};
use chain_tx::{
    codes::{self, Reject},
    envelope::{admit, check_window, SignedTx},
    hash::{address_word, B32, ZERO32},
    header::{SigEntry, TxHeader, ROLE_SIGNER},
    ids::{asset_fake6529, NETWORK_ID_CHAIN_1},
    ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS},
    r19_assets as grant,
    rules::Rules,
    schedule::{
        decode_schedule_file, encode_schedule_file, rule_entry, with_eth_start, Entry, Schedule, TEST_ETH_START,
    },
    schema::Value,
};
use std::{fs, path::Path};

const OWNER: B32 = [0x24; 32];
const SPENDER: B32 = [0x42; 32];
const A: [u8; 20] = [0x11; 20];
const B: [u8; 20] = [0x22; 20];
const TARGET: [u8; 20] = [0x33; 20];
const UNIT: u128 = 1_000_000_000_000_000_000;
const START: u128 = 1_000 * UNIT;

fn schedule() -> Schedule {
    let first = Rules::v1(NETWORK_ID_CHAIN_1);
    let day = first.issuance_start_day;
    let mut entries = vec![Entry::new(1, first.params(), 0, u64::from(day) * DAY_MS)];
    for v in 2..=19 {
        let prior = Schedule::new(entries.clone(), NETWORK_ID_CHAIN_1);
        let row = rule_entry(&prior, v, Some(day + v - 1)).unwrap();
        entries.push(if v == 13 { with_eth_start(row, &TEST_ETH_START) } else { row });
    }
    let sched = Schedule::new(entries, NETWORK_ID_CHAIN_1);
    assert_eq!(sched.check(), Vec::<String>::new());
    sched
}

fn decoded(sched: &Schedule) -> Schedule {
    let bytes = encode_schedule_file(sched.entries()).unwrap();
    let decoded = Schedule::new(decode_schedule_file(&bytes).unwrap(), NETWORK_ID_CHAIN_1);
    assert_eq!(decoded.check(), Vec::<String>::new());
    assert_eq!(encode_schedule_file(decoded.entries()).unwrap(), bytes);
    decoded
}

fn initial() -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 2, next: 2, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    for (id, address) in [(OWNER, A), (SPENDER, B)] {
        let principal = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            anchor: address,
            wallets: 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::principal(&id), &principal).unwrap();
        let binding = AddressBinding { principal_id: id, via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&address), &binding).unwrap();
        typed::put(&mut s, &keys::bound_at(&id, 0), &BoundAt { address }).unwrap();
        records::write(&mut s, &keys::receivable(&address), vec![]).unwrap();
        money::credit(&mut s, Holder::Principal, &id, &asset_fake6529(), START).unwrap();
    }
    records::write(&mut s, &keys::receivable(&TARGET), vec![]).unwrap();
    s
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Transfer,
    Allow,
    Take(u128),
    Revoke,
}

impl Action {
    fn fields(self, expires: u64) -> (u16, Value) {
        let asset = asset_fake6529();
        match self {
            Self::Transfer => {
                let op = Op::BalanceTransfer(BalanceTransfer {
                    asset_id: asset,
                    amount: UNIT,
                    recipient_kind: RECIPIENT_ADDRESS,
                    recipient: address_word(&TARGET),
                    memo: ZERO32,
                });
                (op.code(), op.to_value())
            }
            Self::Allow => (
                grant::SET,
                Value::Struct(vec![
                    Value::b32(&asset),
                    Value::b32(&SPENDER),
                    Value::Uint(10 * UNIT),
                    Value::List(vec![Value::Uint(grant::TRANSFER.into())]),
                    Value::Uint(expires.into()),
                ]),
            ),
            Self::Take(amount) => {
                (grant::TRANSFER, Value::Struct(vec![Value::b32(&OWNER), Value::b32(&asset), Value::Uint(amount)]))
            }
            Self::Revoke => (grant::REVOKE, Value::Struct(vec![Value::b32(&asset), Value::b32(&SPENDER)])),
        }
    }
}

fn prices(rules: &Rules) -> FeeRules {
    FeeRules::new(
        rules
            .fee_resources
            .iter()
            .map(|(id, r)| {
                (
                    *id,
                    FeeResource {
                        kind: r.kind,
                        section_id: r.section_id,
                        target_per_slot: r.target_per_slot,
                        max_per_block: r.max_per_block,
                        min_base_fee: r.min_base_fee,
                        change_denominator: r.change_denominator,
                    },
                )
            })
            .collect(),
    )
    .unwrap()
}

struct Request {
    slot: u64,
    action: Action,
    bytes: Vec<u8>,
}

fn request(sched: &Schedule, slot: u64, expires: u64, action: Action, next: u64) -> Request {
    let rules = sched.rules_at(slot).unwrap();
    let at = sched.slot_start_ms(slot).unwrap();
    let (p, address) = if matches!(action, Action::Take(_)) { (SPENDER, B) } else { (OWNER, A) };
    let (code, body) = action.fields(expires);
    let mut t = SignedTx {
        network_id: NETWORK_ID_CHAIN_1,
        header: TxHeader {
            rule_version: rules.version,
            principal: p,
            key_type: 1,
            key_id: address_word(&address),
            nonce: next,
            not_before: at,
            expires_at: at + 60_000,
            fee_mode: 3,
            max_work: rules.max_tx_work,
            ..TxHeader::default()
        },
        op_type: code,
        op_version: 1,
        body,
        signatures: vec![SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }],
    };
    let policy = prices(rules);
    let rates = policy.txs_base_fees(&policy.base_fees(&[]).unwrap()).unwrap();
    let bytes = t.encode().unwrap().len();
    t.header.max_fee = (bytes as u128) * rates.0 + u128::from(t.header.max_work) * rates.1;
    let raw = t.encode().unwrap();
    assert_eq!(raw.len(), bytes);
    Request { slot, action, bytes: raw }
}

fn run(s: &State, sched: &Schedule, height: u64, req: &Request) -> TxOutcome {
    let r = sched.rules_at(req.slot).unwrap();
    let time_ms = sched.slot_start_ms(req.slot).unwrap();
    let tx = admit(&req.bytes, r).expect("wire form available at this slot");
    check_window(&tx.tx.header, time_ms).unwrap();
    let p = Params {
        rules: r.clone(),
        activation_day: (sched.entries()[0].activation_time_ms / DAY_MS) as u32,
        epochs: EpochClock::of(sched).unwrap(),
    };
    let env = Env {
        block: Block { height, time_ms },
        params: &p,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let policy = prices(r);
    let fees = BlockFees {
        fee_rules: &policy,
        base_fees: fees::base_fees_of(s, &policy).unwrap(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, false, r);
    let result = tx::execute_charged(s, &env, &tx, &[], &step).unwrap();
    if let TxOutcome::Executed(x) = &result {
        let charge = x.fee.unwrap();
        let (per_byte, per_work) = policy.txs_base_fees(&fees.base_fees).unwrap();
        assert_eq!(charge.ru_used, x.ru_used);
        assert!(x.ru_used > 0 && x.ru_used <= tx.tx.header.max_work);
        assert_eq!(charge.base, req.bytes.len() as u128 * per_byte + u128::from(x.ru_used) * per_work);
        assert_eq!((charge.charge, charge.tip), (charge.base, 0));
        assert_eq!(charge.charge + charge.refund, tx.tx.header.max_fee);
    }
    result
}

#[derive(Debug, PartialEq, Eq)]
struct Ledger {
    owner: u128,
    spender: u128,
    recipient: u128,
    fees: u128,
    next_owner: u64,
    next_spender: u64,
    remaining: Option<u128>,
}

impl Ledger {
    fn read(s: &State) -> Self {
        let asset = asset_fake6529();
        let balance = |kind, id| money::balance(s, kind, &id, &asset).unwrap();
        let key = [&[9u8, 3][..], &OWNER, &SPENDER, &asset].concat();
        let remaining = s.get(&key).unwrap().map(|bytes| {
            assert_eq!(bytes.len(), 50);
            assert_eq!(&bytes[..4], &[9, 3, 0, 1]);
            let cap = u128::from_be_bytes(bytes[4..20].try_into().unwrap());
            let spent = u128::from_be_bytes(bytes[20..36].try_into().unwrap());
            assert_eq!(cap, 10 * UNIT);
            assert!(spent <= cap);
            cap - spent
        });
        let out = Self {
            owner: balance(Holder::Principal, OWNER),
            spender: balance(Holder::Principal, SPENDER),
            recipient: balance(Holder::Address, address_word(&TARGET)),
            fees: balance(Holder::System, fees::fee_pool()),
            next_owner: nonce::expected(s, &OWNER, &address_word(&A), 0).unwrap(),
            next_spender: nonce::expected(s, &SPENDER, &address_word(&B), 0).unwrap(),
            remaining,
        };
        assert_eq!(out.owner + out.spender + out.recipient + out.fees, 2 * START);
        assert_eq!(typed::get::<FeeShares, _>(s, &keys::fee_shares()).unwrap().unassigned, out.fees);
        out
    }

    fn apply(&mut self, action: Action, receipt: &Executed) {
        let charge = receipt.fee.unwrap().charge;
        self.fees += charge;
        if matches!(action, Action::Take(_)) {
            self.spender -= charge;
            self.next_spender += 1;
        } else {
            self.owner -= charge;
            self.next_owner += 1;
        }
        if receipt.code != 0 {
            return;
        }
        match action {
            Action::Transfer => {
                self.owner -= UNIT;
                self.recipient += UNIT;
            }
            Action::Allow => self.remaining = Some(10 * UNIT),
            Action::Take(n) => {
                self.owner -= n;
                self.spender += n;
                self.remaining = Some(self.remaining.unwrap() - n);
            }
            Action::Revoke => self.remaining = None,
        }
    }
}

fn agreement(a: &State, b: &State) {
    assert_eq!(a.roots(), b.roots());
    assert_eq!(a.entries().unwrap(), b.entries().unwrap());
    assert_eq!(Ledger::read(a), Ledger::read(b));
}

fn applied(outcome: TxOutcome) -> Executed {
    let TxOutcome::Executed(x) = outcome else { panic!("unexpected refusal {outcome:?}") };
    x
}

fn replay(name: &str, gap: u64) {
    let schedule = schedule();
    let slot = schedule.entries().last().unwrap().activation_slot;
    let first = slot + gap;
    let until = schedule.slot_start_ms(first + 5).unwrap();
    let take = Action::Take;
    let ops = [
        (slot - 1, Action::Transfer, 0, Reject::new(codes::OK)),
        (first, Action::Allow, 1, Reject::new(codes::OK)),
        (first + 1, take(3 * UNIT), 0, Reject::new(codes::OK)),
        (first + 2, take(7 * UNIT + 1), 1, Reject::field(0x2909, 3, 0)),
        (first + 3, take(7 * UNIT), 2, Reject::new(codes::OK)),
        (first + 4, Action::Revoke, 2, Reject::new(codes::OK)),
        (first + 5, take(1), 3, Reject::field(codes::NOT_FOUND, 1, 0)),
    ];
    let log: Vec<_> = ops
        .iter()
        .map(|&(when, action, next, expected)| (request(&schedule, when, until, action, next), expected))
        .collect();
    let mut live = initial();
    let mut model =
        Ledger { owner: START, spender: START, recipient: 0, fees: 0, next_owner: 0, next_spender: 0, remaining: None };
    assert_eq!(Ledger::read(&live), model);
    let mut history = Vec::new();
    for (i, (req, expected)) in log.iter().enumerate() {
        let height = 9 + i as u64;
        let receipt = applied(run(&live, &schedule, height, req));
        assert_eq!((receipt.code, receipt.detail), (expected.code, expected.detail), "{height} {:?}", req.action);
        model.apply(req.action, &receipt);
        live.apply(&receipt.diff).unwrap();
        assert_eq!(Ledger::read(&live), model, "{height}");
        history.push((receipt, live.copy_full()));
    }

    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    let dir = root.join(format!("allowance-{name}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut store = FileStore::open(&dir).unwrap();
    let seed: Diff = initial().entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    store.commit(8, &seed).unwrap();
    drop(store);

    // Catch up from the same initial accounts. Rebuild the schedule from
    // bytes, run each request against the last reopened state and compare
    // every write before committing it. Cross the rule change on a snapshot.
    for (i, ((req, _), (receipt, after))) in log.iter().zip(&history).enumerate() {
        let height = 9 + i as u64;
        let sched = decoded(&schedule);
        let mut store = FileStore::open(&dir).unwrap();
        assert_eq!(store.height(), Some(height - 1));
        assert_eq!(store.cut_bytes(), 0);
        if i == 0 {
            agreement(store.state(), &initial());
        } else {
            agreement(store.state(), &history[i - 1].1);
        }
        let replayed = applied(run(store.state(), &sched, height, req));
        assert_eq!(&replayed, receipt, "height {height}");
        if i % 2 == 0 {
            store.commit(height, &replayed.diff).unwrap();
        } else {
            let prepared = store.state().prepare(replayed.diff).unwrap();
            store.commit_prepared(height, prepared).unwrap();
        }
        if matches!(i, 0 | 3) {
            store.compact().unwrap();
        }
        agreement(store.state(), after);
        drop(store);
        let restored = FileStore::open(&dir).unwrap();
        assert_eq!(restored.height(), Some(height));
        assert_eq!(restored.cut_bytes(), 0);
        agreement(restored.state(), after);
        // Every included action spends its nonce, even when the draw failed.
        let repeated = run(restored.state(), &sched, height + 1, req);
        assert_eq!(repeated, TxOutcome::Inadmissible(Reject::header(codes::NONCE, 7)));
        agreement(restored.state(), after);
    }
    assert_eq!(dir.canonicalize().unwrap().parent(), Some(root.canonicalize().unwrap().as_path()));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn replay_at_activation() {
    replay("on-time", 0)
}

#[test]
fn replay_after_skipped_slots() {
    replay("late", 3)
}

#[test]
fn allowance_starts_at_the_new_rule() {
    let sched = schedule();
    let start = sched.entries().last().unwrap().activation_slot;
    let old = sched.rules_at(start - 1).unwrap();
    let new = sched.rules_at(start).unwrap();
    assert_eq!((old.version, new.version), (18, 19));
    assert!(!old.joint_19() && new.joint_19());
    let expires = sched.slot_start_ms(start + 8).unwrap();
    for action in [Action::Allow, Action::Take(1), Action::Revoke] {
        let req = request(&sched, start, expires, action, 0);
        let admitted = admit(&req.bytes, new).unwrap();
        let code = action.fields(expires).0;
        assert_eq!(admitted.tx.op_type, code);
        assert!(new.accepts_op(code, 1));
        assert!(!old.accepts_op(code, 1));
        assert!(admit(&req.bytes, old).is_err());
    }
}

#[test]
fn a_draw_stops_at_expiry_before_cleanup() {
    let sched = schedule();
    let start = sched.entries().last().unwrap().activation_slot;
    let expires = sched.slot_start_ms(start + 2).unwrap();
    let mut s = initial();
    let set = request(&sched, start, expires, Action::Allow, 0);
    let first = applied(run(&s, &sched, 9, &set));
    assert_eq!(first.code, codes::OK);
    s.apply(&first.diff).unwrap();
    let mut balance = Ledger::read(&s);
    for (i, expected) in [codes::OK, 0x2908].into_iter().enumerate() {
        let next = i as u64;
        let req = request(&sched, start + 1 + next, expires, Action::Take(UNIT), next);
        let x = applied(run(&s, &sched, 10 + next, &req));
        assert_eq!((x.code, x.detail), (expected, 0));
        balance.apply(req.action, &x);
        s.apply(&x.diff).unwrap();
        assert_eq!(Ledger::read(&s), balance);
        assert_eq!(balance.remaining, Some(9 * UNIT));
    }
}

#[test]
fn changing_owner_policy_keeps_only_the_remaining_grant() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::{
        shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET},
        wallet_rules::WalletPolicy,
    };
    let sched = schedule();
    let start = sched.entries().last().unwrap().activation_slot;
    let expiration = sched.slot_start_ms(start + 6).unwrap();
    let mut s = initial();
    let mut model = Ledger::read(&s);
    for (i, action) in [Action::Allow, Action::Take(3 * UNIT)].into_iter().enumerate() {
        let offset = i as u64;
        let req = request(&sched, start + offset, expiration, action, 0);
        let x = applied(run(&s, &sched, 9 + offset, &req));
        assert_eq!((x.code, x.detail), (codes::OK, 0));
        model.apply(action, &x);
        s.apply(&x.diff).unwrap();
        assert_eq!(Ledger::read(&s), model);
    }
    // The wallet's new policy is the starting state for the next draw.
    // This fixture does not execute or authorize a change of policy.
    let members =
        [A, [0x55; 20]].into_iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(&a) }).collect();
    let both = vec![
        PolicyNode::new(node::MEMBER, vec![], vec![0]),
        PolicyNode::new(node::MEMBER, vec![], vec![1]),
        PolicyNode::new(node::ALL, vec![0, 1], vec![]),
    ];
    let policy = WalletPolicy::from_rules(members, vec![(class::MONEY, both.clone()), (class::POLICY, both)], 0, 7);
    policy.check(sched.rules_at(start).unwrap()).unwrap();
    assert!(!policy.meets(class::MONEY, 1));
    assert!(policy.meets(class::MONEY, 3));
    wallet::put(&mut s, &A, &WalletRecord::first(policy), false).unwrap();
    assert_eq!(Ledger::read(&s), model);
    for (i, (amount, expected)) in [(7 * UNIT, codes::OK), (1, 0x2909)].into_iter().enumerate() {
        let offset = i as u64;
        let req = request(&sched, start + 2 + offset, expiration, Action::Take(amount), 1 + offset);
        let x = applied(run(&s, &sched, 11 + offset, &req));
        assert_eq!(x.code, expected);
        model.apply(req.action, &x);
        s.apply(&x.diff).unwrap();
        assert_eq!(Ledger::read(&s), model);
        assert_eq!(model.remaining, Some(0));
    }
}
