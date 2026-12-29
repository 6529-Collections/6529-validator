//! Start from signed producers on the combined clock where available.
//! A legacy KEEP state is marked separately. Replay the actual queued
//! item just before, on and after its edge.
use super::*;
use chain_exec::{handlers::market, items};
use chain_state::queue::{self, Item, AI_RECLAIM, EXPIRY, MARKET};
use chain_tx::{
    market_ops as mo,
    ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS},
};

const ONE: u128 = 1_000_000_000_000_000_000;

#[path = "auxiliary_timers.rs"]
mod auxiliary;
#[path = "shared_timers.rs"]
mod shared;

fn submit(x: &mut Run, who: u8, principal: B32, op: Op, expected: u16) -> B32 {
    x.request(who, principal, (op.code(), op.version()), op.to_value(), expected)
}

fn single(x: &Run, lane: u8, kind: u16) -> Item {
    let head = queue::head(&x.s, lane).unwrap();
    assert_eq!(head.pending, 1, "{kind:04X}");
    let prefix = keys::KeyBuilder::new(keys::family::QUEUE_ITEM).u8(lane).build();
    let row = x.s.range_counted(&prefix, 1).unwrap();
    let (_, fields) = records::decode_key(&row[0].0).unwrap();
    let bucket = u64::try_from(fields[1].as_uint().unwrap()).unwrap();
    let index = u64::try_from(fields[2].as_uint().unwrap()).unwrap();
    let item = queue::item(&x.s, lane, bucket, index).unwrap();
    assert_eq!(item.kind, kind);
    assert_eq!(item.due_time / DAY, bucket);
    item
}

fn pass(x: &mut Run, lane: u8, item: &Item) {
    let due = item.due_time;
    let end = (due / DAY + 1) * DAY;
    let slot = u64::from(x.p.slot_ms);
    for now in [end - slot, end, end + slot] {
        assert!(x.now <= now);
        x.now = now;
        let env = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms: now },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let run = replay(&mut x.s, x.height, |s| {
            match lane {
                EXPIRY => items::run_queue(s, &env, 64, 50_000_000),
                MARKET => items::run_market_queue(s, &env, 64, 50_000_000),
                AI_RECLAIM => chain_exec::halt_clock::reclaim(s, &env, 50_000_000),
                _ => unreachable!(),
            }
            .unwrap()
        });
        x.height += 1;
        if now == end {
            assert_eq!(run.ran, [(due / DAY, 0)]);
            assert!(run.work > 0);
            println!(
                "DUE|{:04X}|{lane}|{due}|{now}|{}|{}",
                item.kind,
                run.work,
                std::thread::current().name().unwrap()
            );
        } else {
            assert_eq!(run, items::QueueRun::default());
        }
        assert_eq!(queue::head(&x.s, lane).unwrap().pending, u64::from(now < end));
    }
}

impl Run {
    // Take the queued branch without disturbing the owner's immediate
    // transaction, later deadline or refusal on the original branch.
    pub(crate) fn expiry_branch(&self, kind: u16) -> Self {
        assert!(self.electors.is_none());
        let lane = match kind {
            0x0f37 | 0x0f39 | 0x0f54 | 0x0f80 => EXPIRY,
            0x0f88 | 0x0f8d | 0x0f8e => MARKET,
            _ => unreachable!(),
        };
        let mut branch = Self {
            last_detail: self.last_detail,
            p: self.p.clone(),
            s: self.s.fork(),
            electors: None,
            lists: self.lists.clone(),
            now: self.now,
            height: self.height,
            paid: self.paid,
            person_paid: self.person_paid,
        };
        let item = single(&branch, lane, kind);
        pass(&mut branch, lane, &item);
        branch
    }
}

#[test]
fn a_senior_wallet_reclaims_its_held_identity_on_an_inherited_keep_deadline() {
    use chain_exec::{
        bindings::{self, held},
        membership,
        typed::{Hold, Principal},
    };
    let mut x = Run::new();
    let day = x.funded_day();
    // KEEP belongs to the alternate identity profile. These are seeded
    // queue inputs, never an admission of 010D on the combined clock.
    assert!(!x.p.rules.accepts_op(Op::IdentityKeep.code(), 1));
    let due = x.now + x.p.keep_wait_ms;
    let p = person(1);
    let w = wallet(1).address();
    let pr = membership::principal(&x.s, &p).unwrap();
    typed::put(&mut x.s, &keys::principal(&p), &Principal { status: Principal::HELD, ..pr }).unwrap();
    typed::put(
        &mut x.s,
        &keys::hold(&p),
        &Hold { held_day: day - 1, senior_at_hold: 1, seniors: vec![w], keep_ends_ms: due, contested: 0 },
    )
    .unwrap();
    records::write(&mut x.s, &keys::keep(&p, &w), vec![]).unwrap();
    queue::add(&mut x.s, EXPIRY, x.now, held::keep_due_item(&p, due)).unwrap();
    let item = single(&x, EXPIRY, 0x0f3f);
    assert_eq!(item, held::keep_due_item(&p, x.now + x.p.keep_wait_ms));
    assert!(records::exists(&x.s, &keys::keep(&p, &w)).unwrap());
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &keys::hold(&p)).unwrap());
    assert!(!records::exists(&x.s, &keys::keep(&p, &w)).unwrap());
    assert_eq!(membership::principal(&x.s, &p).unwrap().status, Principal::ACTIVE);
    assert_eq!(bindings::binding_of(&x.s, &w).unwrap().unwrap().principal_id, p);
}

#[test]
fn an_unused_large_payment_hold_is_cleared_without_transferring_money() {
    use chain_exec::{
        holds,
        wallet::{put, WalletRecord},
    };
    use chain_tx::{
        holds::{PaymentHold, HOLD},
        shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET},
        wallet_rules::WalletPolicy,
    };
    let mut x = Run::new();
    let w = wallet(1).address();
    let policy = WalletPolicy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: addr(1) }],
        [class::MONEY, class::POLICY, class::EVERYDAY]
            .into_iter()
            .map(|c| (c, vec![PolicyNode::new(node::MEMBER, vec![], vec![0])]))
            .collect(),
        10 * ONE,
        7,
    );
    put(&mut x.s, &w, &WalletRecord::first(policy), false).unwrap();
    let send = Op::BalanceTransfer(BalanceTransfer {
        asset_id: x.cur(),
        amount: 200 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: addr(2),
        memo: ZERO32,
    });
    let body = SignedTx {
        network_id: x.p.rules.network_id,
        header: TxHeader::default(),
        op_type: send.code(),
        op_version: send.version(),
        body: send.to_value(),
        signatures: vec![],
    }
    .body_bytes()
    .unwrap();
    let op = Op::PaymentHold(PaymentHold {
        action: HOLD,
        op_type: send.code(),
        op_version: send.version() as u8,
        body,
        hold_id: ZERO32,
    });
    submit(&mut x, 1, ZERO32, op, 0);
    let item = single(&x, EXPIRY, 0x0f41);
    let record = holds::held(&x.s, &w).unwrap().unwrap();
    assert_eq!(record.holds.len(), 1);
    let entry = &record.holds[0];
    assert_eq!(entry.amount, 200 * ONE);
    assert_eq!(item, holds::hold_end_item(&w, &entry.hold_id, entry.end_ms));
    pass(&mut x, EXPIRY, &item);
    assert_eq!(holds::held(&x.s, &w).unwrap(), None);
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
}

#[test]
fn an_approval_ends_on_the_open_contract_profile_only() {
    use chain_exec::{
        approvals,
        typed::{EthAccount, EthHeader, EthSlot},
    };
    use chain_tx::{
        approvals::{self as ap, ApprovalProve},
        hash::keccak256,
    };
    let mut x = Run::new();
    // The combined trial clock leaves the approval producer closed.
    // Exercise the other valid contract setting in a separate local profile.
    assert_eq!(x.p.rules.approvals_contract, [0; 20]);
    assert!(!ap::prove_open(&x.p.rules));
    x.p.rules.approvals_contract = ap::APPROVALS_CONTRACT;
    let r = &x.p.rules;
    assert!(actions::active(r));
    assert!(ap::prove_open(r));
    println!("OPEN-APPROVALS|0F44|0128|{}", chain_tx::hash::hex(&r.approvals_contract));
    let w = [0xe3; 20];
    let code = [0x60, 0x01, 0x50, 0x00];
    let a = ApprovalProve { wallet: w, kind: ap::kind::TRANSACTION, id: [0x54; 32], number: 96, code_at: 94 };
    let change = ap::change_id(a.kind, &a.id);
    let slot = ap::prove_slot(&w, &r.network_id, &change);
    let end = x.now + r.eth_approval_lifetime_ms;
    let k = keys::eth_approval_proven(&w, &change);
    // Hold the synthetic header, slot and wallet code as input facts.
    let header = EthHeader { timestamp: r.approval_facts_until - 1, ..EthHeader::default() };
    typed::put(&mut x.s, &keys::eth_header(a.number), &header).unwrap();
    let sk = keys::eth_slot(a.number, &r.approvals_contract, &slot);
    let fact = EthSlot { proven: 1, word: ap::word(95, ap::code_facts(&code)), expires_ms: end };
    typed::put(&mut x.s, &sk, &fact).unwrap();
    let ak = keys::eth_account(a.code_at, &w);
    let sender = EthAccount { exists: 1, code_hash: keccak256(&code), expires_ms: end, ..EthAccount::default() };
    let op = Op::ApprovalProve(a);
    submit(&mut x, 1, ZERO32, op.clone(), chain_tx::codes::NOT_FOUND);
    assert!(!records::exists(&x.s, &k).unwrap());
    typed::put(&mut x.s, &ak, &sender).unwrap();
    for who in [1, 2] {
        submit(&mut x, who, ZERO32, op.clone(), 0);
        assert_eq!(typed::get::<typed::EthApprovalProven, _>(&x.s, &k).unwrap().expires_ms, end);
    }
    let item = single(&x, EXPIRY, 0x0f44);
    assert_eq!(item.due_time, end);
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &k).unwrap());
    assert!(approvals::is_approval_signer(&x.s, &w).unwrap());
}

#[test]
fn one_of_two_seniors_cannot_remove_the_other_before_control_due() {
    use chain_exec::{bindings, membership};
    use chain_tx::ops::IdentityRemove;
    let mut x = Run::new();
    let p = person(1);
    let w = wallet(51).address();
    let meta = typed::Meta { tdh_cycle_current: (x.now / DAY) as u32 };
    typed::put(&mut x.s, &keys::meta(), &meta).unwrap();
    membership::bind(&mut x.s, &p, &w, membership::VIA_JOINED, 1, 1, x.p.ptdh()).unwrap();
    let remove = Op::IdentityRemove(IdentityRemove { wallet: w });
    submit(&mut x, 1, p, remove, 0);
    let item = single(&x, EXPIRY, 0x0f45);
    let key = keys::control_change(&item.object_ref);
    let change = typed::get::<typed::ControlChange, _>(&x.s, &key).unwrap();
    assert_eq!((change.status, change.wallet, change.due_ms), (typed::ControlChange::PENDING, w, item.due_time));
    assert_eq!(bindings::binding_of(&x.s, &w).unwrap().unwrap().principal_id, p);
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &key).unwrap());
    assert!(!records::exists(&x.s, &keys::control_pending(&p)).unwrap());
    assert!(bindings::binding_of(&x.s, &w).unwrap().is_none());
    assert_eq!(membership::left(&x.s, &w).unwrap().unwrap().left_ms, x.now - u64::from(x.p.slot_ms));
    assert_eq!(membership::principal(&x.s, &p).unwrap().wallets, 1);
}

#[test]
fn a_revoked_session_is_cleaned_before_its_original_grant_end() {
    use chain_tx::ops::{budget, code, BudgetLimit, CapabilityGrant, CapabilityRevoke, ACCEPT_NONE, GRANTEE_KEY};
    for revoke in [false, true] {
        let mut x = Run::new();
        let expires = T + 3 * DAY;
        let key = addr(40);
        let grantee = keys::session_key(&person(1), &key);
        let g = Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: GRANTEE_KEY,
            grantee: key,
            grantee_key_type: 1,
            grantee_public_key: vec![],
            ops: vec![code::PROFILE_REPLACE],
            flags: 0,
            scopes: vec![],
            budgets: vec![BudgetLimit { kind: budget::FEE, asset_id: x.cur(), limit: ONE }],
            not_before: 0,
            expires_at: expires,
            accept_mode: ACCEPT_NONE,
        });
        let id = ids::object_id(&submit(&mut x, 1, person(1), g, 0), 0, ids::kind::CAPABILITY);
        let item = single(&x, EXPIRY, 0x0f31);
        assert_eq!(item, items::grant_end(&id, expires));
        assert_eq!(typed::get::<typed::SessionKey, _>(&x.s, &grantee).unwrap().grant_id, id);
        if revoke {
            let end = Op::CapabilityRevoke(CapabilityRevoke { grant_id: id, expected_version: 1, p2p_seq_cutoff: 0 });
            x.now += u64::from(x.p.slot_ms);
            submit(&mut x, 2, person(2), end.clone(), chain_tx::codes::NOT_AUTHORIZED_FOR_OBJECT);
            submit(&mut x, 1, person(1), end, 0);
            let b = x.now / DAY;
            let cleanup = queue::item(&x.s, EXPIRY, b, 0).unwrap();
            assert_eq!(cleanup, items::namespace_cleanup(&id, &person(1), &key, x.now));
            let at = (b + 1) * DAY;
            assert!(x.replay_due(at - u64::from(x.p.slot_ms), false).ran.is_empty());
            assert!(records::exists(&x.s, &grantee).unwrap());
            assert_eq!(x.replay_due(at, false).ran, [(b, 0)]);
            assert!(!records::exists(&x.s, &grantee).unwrap());
            assert!(records::exists(&x.s, &keys::capability(&id)).unwrap());
            assert_eq!(single(&x, EXPIRY, 0x0f31), item);
        }
        pass(&mut x, EXPIRY, &item);
        assert!(!records::exists(&x.s, &grantee).unwrap());
        assert!(!records::exists(&x.s, &keys::capability(&id)).unwrap());
        let p: typed::Principal = typed::get(&x.s, &keys::principal(&person(1))).unwrap();
        assert_eq!((p.session_keys, p.grants), (0, 0));
    }
}

#[test]
fn an_unclaimed_transfer_returns_to_the_sending_address() {
    let mut x = Run::new();
    let recipient = addr(40);
    let amount = x.p.min_pending_amount.max(ONE);
    let send = Op::BalanceTransfer(BalanceTransfer {
        asset_id: x.cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient,
        memo: ZERO32,
    });
    submit(&mut x, 1, ZERO32, send, 0);
    let item = single(&x, EXPIRY, 0x0f3c);
    assert_eq!(item.due_time, T + x.p.pending_expiry_ms);
    assert!(records::exists(&x.s, &keys::pending(&item.object_ref)).unwrap());
    assert_eq!(x.cash(1), BAL - amount);
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &keys::pending(&item.object_ref)).unwrap());
    assert_eq!(x.cash(1), BAL);
    assert_eq!(money::balance(&x.s, HolderKind::Address, &recipient, &x.cur()).unwrap(), 0);
}

#[test]
fn a_controlled_escrow_returns_its_funding_at_the_automatic_end() {
    use chain_tx::escrow::{controller, template, EscrowCreate, EscrowPayout};
    let mut x = Run::new();
    let create = Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::CONTROLLED,
        asset_id: x.cur(),
        target: 3 * ONE,
        initial_amount: ONE,
        controller_kind: controller::PRINCIPAL,
        controller: person(1),
        deadline: T + 30 * DAY,
        payouts: vec![EscrowPayout { rank: 0, payee: wallet(4).address(), amount: 3 * ONE }],
        ..Default::default()
    }));
    let id = ids::escrow_id(&submit(&mut x, 1, person(1), create, 0));
    let item = single(&x, EXPIRY, 0x0f40);
    assert_eq!(item.object_ref, id);
    assert_eq!(x.cash(1), BAL - ONE);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), ONE);
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &keys::escrow(&id)).unwrap());
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(1), x.cash(4)), (BAL, BAL));
}

#[test]
fn a_currency_lock_lasts_through_its_grace_period() {
    use chain_tx::r19_bridge as lock;
    let mut x = Run::new();
    let timeout = T + lock::MIN_MS;
    let create = S(vec![b(x.cur()), N(ONE), b(addr(2)), b(lock::secret_hash(&[33; 32])), N(timeout.into())]);
    let tx = x.request(1, ZERO32, (lock::CREATE, 1), create, 0);
    let item = single(&x, EXPIRY, 0x0f43);
    let id = ids::object_id(&tx, 0, 0x0b03);
    assert_eq!(item.object_ref, id);
    assert_eq!(item.due_time, timeout + lock::GRACE_MS);
    assert_eq!(x.cash(1), BAL - ONE);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), ONE);
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &keys::hash_lock(&id)).unwrap());
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
}

#[test]
fn a_standing_escrow_waits_out_a_gap_then_returns_and_purges_one_member() {
    use chain_tx::standing as op;
    fn day(x: &mut Run, at: u64) {
        x.height += (at - x.now) / u64::from(x.p.slot_ms);
        x.now = at;
        let env = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms: at },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        replay(&mut x.s, x.height, |s| chain_exec::handlers::standing::seed_apply(s, &env).unwrap());
        x.height += 1;
    }
    fn step(x: &mut Run, kind: u16, cost: u64) {
        let item = single(x, EXPIRY, kind);
        let env = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms: x.now },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let ran = replay(&mut x.s, x.height, |s| items::run_queue(s, &env, 64, 0).unwrap());
        x.height += 1;
        assert_eq!(ran.ran.len(), 1);
        assert_eq!(ran.work, cost);
        println!("STANDING-END|{kind:04X}|{}|{}|{cost}", item.due_time, x.now);
    }
    let mut x = Run::new();
    chain_state::randao::anchor(&mut x.s, &[8; 32]).unwrap();
    let name = "eligible";
    let pk = keys::principal(&person(3));
    let mut participant = typed::get::<typed::Principal, _>(&x.s, &pk).unwrap();
    participant.handle = name.into();
    typed::put(&mut x.s, &pk, &participant).unwrap();
    typed::put(
        &mut x.s,
        &keys::handle(name),
        &typed::Handle { status: typed::Handle::CLAIMED, principal_id: person(3), since: 1, reserved_until: 0 },
    )
    .unwrap();
    day(&mut x, T);
    let leaf = S(vec![N(37), L(vec![]), Value::Bytes([&[1][..], &[0; 40]].concat())]);
    let pay =
        S(vec![b(x.cur()), N(10), N(1), N(1), N(100), z(), Value::Bytes(vec![]), N(0), L(vec![leaf]), L(vec![]), z()]);
    let tx = x.request(1, person(1), (op::OPEN, 1), pay, 0);
    let id = ids::object_id(&tx, 0, op::OPEN);
    let pk = [&[0x0b, 0x10][..], &id].concat();
    let join = S(vec![b(id), N(1), N(0), z(), N(0), z(), Value::Bytes(vec![]), Value::Bytes(vec![])]);
    x.request(2, person(2), (op::JOIN, 1), join.clone(), 0x2b17);
    x.request(3, person(3), (op::JOIN, 1), join, 0);
    assert_eq!(x.cash(1), BAL - 100);
    let first = single(&x, EXPIRY, 0x0f48);
    assert_eq!(first.object_ref, id);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 100);
    let close = (first.due_time / DAY + 1) * DAY;
    day(&mut x, close);
    step(&mut x, 0x0f48, 5000);
    let later = single(&x, EXPIRY, 0x0f48);
    assert_eq!(later.due_time, close + 2 * DAY);
    assert_eq!(x.cash(1), BAL - 100);
    for i in 1..=3 {
        day(&mut x, close + i * DAY);
    }
    step(&mut x, 0x0f48, 5000);
    assert_eq!(x.cash(1), BAL);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert!(x.s.get(&pk).unwrap().is_some());
    x.now += u64::from(x.p.slot_ms);
    step(&mut x, 0x0f49, 8000);
    assert!(x.s.get(&pk).unwrap().is_none());
    assert_eq!(queue::head(&x.s, EXPIRY).unwrap(), queue::Head::default());
    assert!(x.replay_due(x.now + DAY, false).ran.is_empty());
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
    // The member gives up the handle used to qualify. Its temporary
    // reservation and right of take-back must expire together.
    let release = Op::HandleRelease(chain_tx::identity_extras::HandleRelease { expected_current: name.into() });
    submit(&mut x, 3, person(3), release, 0);
    let item = single(&x, EXPIRY, 0x0f32);
    assert_eq!(item, items::cooldown_end(name, x.now + x.p.handle_cooldown_ms));
    let key = keys::handle_take_back(&person(3));
    assert_eq!(typed::get::<typed::HandleTakeBack, _>(&x.s, &key).unwrap().handle, name);
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &keys::handle(name)).unwrap());
    assert!(!records::exists(&x.s, &key).unwrap());
}

#[test]
fn a_stored_order_unlocks_the_makers_unit() {
    let mut x = Run::new();
    let root = x.units(W, 1, 1, false);
    let create = Op::OrderCreate(Box::new(mo::OrderCreate {
        side: mo::side::SELL,
        work_id: W,
        class_index: 1,
        serial: 1,
        quantity: 1,
        unit_price: 100,
        end_unit_price: 100,
        pay_asset: x.cur(),
        expires_ms: T + DAY,
        bind: market::unit_bind(&root, 1, 1, &x.unit(W, 1)),
        ..Default::default()
    }));
    let id = ids::object_id(&submit(&mut x, 1, ZERO32, create, 0), 0, keys::family::ORDER);
    let item = single(&x, MARKET, 0x0f87);
    assert_eq!(item.object_ref, id);
    assert_eq!(x.unit(W, 1).lock_ref, id);
    pass(&mut x, MARKET, &item);
    assert!(!records::exists(&x.s, &keys::order(&id)).unwrap());
    let unit = x.unit(W, 1);
    assert_eq!((unit.lock_ref, unit.holder), (ZERO32, addr(1)));
    assert_eq!(x.cash(1), BAL);
}

#[test]
fn an_unaccepted_nft_receipt_returns_the_unit() {
    let mut x = Run::new();
    x.units(W, 1, 1, false);
    let key = keys::nft_class(&W, 1);
    let mut class = typed::get::<NftClass, _>(&x.s, &key).unwrap();
    class.gift_rule = no::gift::FREE;
    typed::put(&mut x.s, &key, &class).unwrap();
    let transfer = Op::NftTransfer(no::NftTransfer {
        work_id: W,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(40),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    });
    submit(&mut x, 1, ZERO32, transfer, 0);
    let item = single(&x, EXPIRY, 0x0f86);
    assert!(records::exists(&x.s, &keys::receipt(&item.object_ref)).unwrap());
    assert_eq!(x.unit(W, 1).status, typed::Unit::PENDING);
    pass(&mut x, EXPIRY, &item);
    assert!(!records::exists(&x.s, &keys::receipt(&item.object_ref)).unwrap());
    let unit = x.unit(W, 1);
    assert_eq!((unit.status, unit.holder), (typed::Unit::HELD, addr(1)));
}

#[test]
fn channel_reclaim_and_bond_release_pay_different_wallets() {
    use chain_tx::{
        ai_channels::{channel_id, ChannelOpen},
        testing::SessionKey,
    };
    let mut x = Run::new();
    let provider = addr(1);
    typed::put(
        &mut x.s,
        &keys::provider(&provider),
        &typed::Provider { version: 1, status: 1, offers: 1, keys: vec![0], ..Default::default() },
    )
    .unwrap();
    typed::put(
        &mut x.s,
        &keys::serving_key(&provider, 0),
        &typed::ServingKey { public_key: [5; 32], active_from: 1, retired_at: 0 },
    )
    .unwrap();
    x.request(1, ZERO32, (0x1006, 1), S(vec![N(2 * ONE)]), 0);
    let open = Op::ChannelOpen(ChannelOpen {
        provider,
        amount: ONE,
        expires_at: T + 4 * DAY,
        key_type: 2,
        key: SessionKey::from_seed(b"trial voucher").public_key(),
    });
    use chain_exec::handlers::ai_payments::legacy;
    assert!(legacy::converting(&x.s, &x.p.rules).unwrap());
    submit(&mut x, 2, ZERO32, open.clone(), chain_tx::codes::STATUS);
    for _ in 0..400 {
        x.now += u64::from(x.p.slot_ms);
        let e = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms: x.now },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let r = replay(&mut x.s, x.height, |s| legacy::run(s, &e, legacy::LIMIT).unwrap());
        x.height += 1;
        assert!(r.steps > 0 && r.work <= legacy::LIMIT);
        if r.finished {
            break;
        }
    }
    assert!(!legacy::converting(&x.s, &x.p.rules).unwrap());
    let id = channel_id(&submit(&mut x, 2, ZERO32, open, 0));
    let item = single(&x, AI_RECLAIM, 0x0f38);
    assert_eq!(item.object_ref, id);
    assert_eq!((x.cash(1), x.cash(2)), (BAL - 2 * ONE, BAL - ONE));
    assert_eq!(money::balance(&x.s, HolderKind::Channel, &id, &x.cur()).unwrap(), ONE);
    pass(&mut x, AI_RECLAIM, &item);
    assert!(!records::exists(&x.s, &keys::channel(&id)).unwrap());
    assert_eq!(money::balance(&x.s, HolderKind::Channel, &id, &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(1), x.cash(2)), (BAL - 2 * ONE, BAL));
    x.request(1, ZERO32, (0x1007, 1), S(vec![]), 0);
    let item = single(&x, EXPIRY, 0x0f3a);
    assert_eq!(item.object_ref, provider);
    assert_eq!(money::balance(&x.s, HolderKind::Bond, &provider, &x.cur()).unwrap(), 2 * ONE);
    pass(&mut x, EXPIRY, &item);
    assert_eq!(money::balance(&x.s, HolderKind::Bond, &provider, &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
}
