//! Signed, synthetic wallet payments on the local combined rule only.
#![cfg(feature = "test-clock")]
use chain_exec::{
    fees::{BlockFees, FeeRules, FeeStep},
    items, money,
    tdh::HeldLists,
    tx,
    typed::{self, IdentityImport, Provider},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind as H},
    state::{Diff, Overlay, Recorder, StateView},
    State,
};
use chain_tx::{
    envelope::SignedTx,
    hash::{address_word, B32},
    header::TxHeader,
    rules::Rules,
    schema::Value::{self, List as L, Struct as S, Uint as N},
    sig::Native,
    testing::{SessionKey, Wallet},
};
#[path = "ai_payments_preview/legacy.rs"]
mod legacy;

const ONE: u128 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;
fn send(s: &mut State, env: &Env<'_>, w: &Wallet, nonce: u64, op: u16, fields: Vec<Value>) -> B32 {
    expect_tx(s, env, w, nonce, op, fields, 0)
}

fn expect_tx(s: &mut State, env: &Env<'_>, w: &Wallet, nonce: u64, op: u16, fields: Vec<Value>, expected: u16) -> B32 {
    let now = env.block.time_ms;
    let header = TxHeader {
        rule_version: env.params.rules.version,
        key_type: 1,
        key_id: address_word(&w.address()),
        nonce,
        not_before: now - 1000,
        expires_at: now + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 6_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: env.params.network_id,
        header,
        op_type: op,
        op_version: 1,
        body: S(fields),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&id));
    // Use the bound for this body and a wallet with no policy. A larger
    // work limit reserves more than the exit allowance before the refund.
    let body = chain_tx::ops::Op::from_value(op, &tx.body).unwrap();
    tx.header.max_work = if chain_tx::work::ai_channels::prices(op) {
        chain_tx::work::ai_channels::least_max_work(&body, &tx.signatures, &env.params.rules).unwrap()
    } else {
        chain_tx::work::admission_bound(&body, &tx.signatures, &env.params.rules, false).unwrap()
    };
    // Compare the advertised bound to the same rule set outside the rehearsal.
    if chain_tx::ai_payments::index_hold(&env.params.rules) {
        // A changed network id disables the combined schedule. Use the independently
        // defined v19 preview for the same ticket operation when comparing costs.
        let ordinary = if chain_tx::actions::active(&env.params.rules) {
            Rules::rule19_devnet([0x43; 32])
        } else {
            let mut same = env.params.rules.clone();
            same.network_id = [0x43; 32];
            same
        };
        let base = if chain_tx::work::ai_channels::prices(op) {
            chain_tx::work::ai_channels::least_max_work(&body, &tx.signatures, &ordinary).unwrap()
        } else {
            chain_tx::work::admission_bound(&body, &tx.signatures, &ordinary, false).unwrap()
        };
        let extra = if matches!(op, 0x1010 | 0x1011 | 0x1018) { ordinary.prices().read() } else { 0 };
        // The trial charges the live-clock read as well as the index for the deposit and ticket operations.
        let clock = if chain_tx::actions::active(&env.params.rules) && matches!(op, 0x1018..=0x101b) {
            env.params.rules.prices().read()
        } else {
            0
        };
        assert_eq!(tx.header.max_work, base + extra + clock);
    }
    let id = tx.tx_id().unwrap();
    tx.signatures[0] = w.entry(&id);
    let bytes = tx.encode().unwrap();
    let prices = FeeRules::new(
        env.params
            .rules
            .fee_resources
            .iter()
            .map(|(id, p)| {
                (
                    *id,
                    chain_econ::fees::FeeResource {
                        kind: p.kind,
                        section_id: p.section_id,
                        target_per_slot: p.target_per_slot,
                        max_per_block: p.max_per_block,
                        min_base_fee: p.min_base_fee,
                        change_denominator: p.change_denominator,
                    },
                )
            })
            .collect(),
    )
    .unwrap();
    let fees = BlockFees {
        fee_rules: &prices,
        base_fees: prices.first_base_fees(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    if chain_tx::ai_payments::index_hold(&env.params.rules) && matches!(op, 0x1010 | 0x1011 | 0x1018) {
        tx.header.max_work =
            chain_tx::work::admission_bound(&body, &tx.signatures, &env.params.rules, false).unwrap() - 1;
        let low_id = tx.tx_id().unwrap();
        tx.signatures[0] = w.entry(&low_id);
        let low = tx.encode().unwrap();
        let (a, signers) = tx::admit_signed_at(s, &low, &env.params.rules, &env.block, &Native).unwrap();
        let step = FeeStep::new(&fees, signers.fee_allowance, &env.params.rules);
        assert_eq!(
            tx::execute_charged(s, env, &a, &signers.cosigners, &step).unwrap(),
            TxOutcome::Inadmissible(chain_tx::codes::Reject::header(chain_tx::codes::WORK_EXHAUSTED, 14))
        );
    }
    let execute = |view: &dyn StateView| {
        let (a, signers) = tx::admit_signed_at(view, &bytes, &env.params.rules, &env.block, &Native)
            .unwrap_or_else(|e| panic!("{op:x} admission: {e:?}"));
        let step = FeeStep::new(&fees, signers.fee_allowance, &env.params.rules);
        match tx::execute_charged(view, env, &a, &signers.cosigners, &step).unwrap() {
            TxOutcome::Executed(e) => {
                assert_eq!(e.code, expected, "{op:x} detail {}", e.detail);
                if e.code == 0 {
                    assert_eq!(e.detail, 0);
                }
                let fee = e.fee.unwrap();
                let charged = fee.charge;
                let reserve = charged + fee.refund;
                assert_eq!(
                    charged,
                    bytes.len() as u128 * fees.base_fees[0].1 + u128::from(e.ru_used) * fees.base_fees[1].1
                );
                println!(
                    "rule {} op {op:x} {} bytes {} RU {charged} fee {reserve} reserve",
                    env.params.rules.version,
                    bytes.len(),
                    e.ru_used
                );
                ((e.ru_used, charged), e.diff)
            }
            TxOutcome::Inadmissible(r) => panic!("{op:x} refused: {r:?}"),
        }
    };
    let reads = replay(s, execute);
    if op == 0x1018 && env.params.network_id == chain_exec::handlers::ai_payments::legacy::NETWORK {
        let probe = reads.contains(&[0xe1u8, 0x35][..]);
        assert_eq!(probe, env.params.rules.joint_version() == 19);
        println!(
            "FUND rule={} nonce={nonce} code={expected} distinct_reads={} cursor_read={}",
            env.params.rules.version,
            reads.len(),
            u8::from(probe)
        );
    }
    id
}

fn settle(s: &mut State, env: &Env<'_>) {
    replay(s, |view| {
        let mut overlay = Overlay::new(view);
        let run = items::run_queue(&mut overlay, env, 10, 1_000_000).unwrap();
        assert!(!run.ran.is_empty());
        (run, overlay.into_diff())
    });
}

fn replay<T: Eq + std::fmt::Debug>(
    s: &mut State,
    execute: impl Fn(&dyn StateView) -> (T, Diff),
) -> std::collections::BTreeSet<Vec<u8>> {
    let rec = Recorder::new(s);
    let out = execute(&rec);
    let reads = rec.keys();
    let mut keys = reads.clone();
    keys.extend(out.1.keys().cloned());
    let (app, registration) = s.roots();
    let mut witness = State::decode_witness(&s.witness(&keys).encode_witness(), &app, &registration).unwrap();
    assert_eq!(execute(&witness), out);
    s.apply(&out.1).unwrap();
    witness.apply(&out.1).unwrap();
    assert_eq!(s.roots(), witness.roots());
    reads
}
#[test]
fn signed_payments_and_expiry() {
    let mut r = Rules::rule19_devnet([0x43; 32]);
    exercise(r.clone());
    r.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    r.currency_asset = chain_tx::ids::asset_6529();
    exercise(r);
}
fn exercise(r: Rules) {
    let mut s = State::new();
    let p = Params::lone(r);
    let mut env = Env {
        params: &p,
        block: Block { height: 9, time_ms: NOW },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let cur = p.currency_asset;
    let (who, payer) = seed(&mut s, cur);
    let provider = address_word(&who.address());
    send(&mut s, &env, &who, 0, 0x1006, vec![N(2 * ONE)]);
    send(&mut s, &env, &who, 1, 0x1008, vec![N(ONE)]);
    let signer = SessionKey::from_seed(b"payment key");
    let expires = NOW + 40 * DAY;
    let key =
        S(vec![N(2), Value::b32(&signer.public_key()), N(expires.into()), N(12 * ONE), N((expires / 1000).into())]);
    let funds = if cur == chain_tx::ids::asset_fake6529() { 49 * ONE } else { 50 * ONE };
    let id = send(
        &mut s,
        &env,
        &payer,
        0,
        0x1018,
        vec![Value::b32(&[0; 32]), Value::b32(&cur), N(funds), N(ONE), L(vec![key]), L(vec![Value::b32(&provider)])],
    );
    let d = chain_tx::ids::object_id(&id, 0, 0x120b);
    let mut t = chain_tx::ai_payments::Ticket {
        id: d,
        provider,
        face: ONE,
        minimum: ONE,
        prob: 1 << 62,
        nonce: 0,
        expires: NOW + 2 * DAY,
        receipt: [3; 32],
        rand: [4; 32],
        index: 0,
        sig: vec![],
    };
    for nonce in 1..100 {
        t.nonce = nonce;
        t.sig = signer.sign(&t.digest(&p.network_id)).to_vec();
        if t.wins() {
            break;
        }
    }
    assert!(t.wins());
    let ticket = S(vec![
        Value::b32(&d),
        Value::b32(&provider),
        N(t.face),
        N(t.minimum),
        N(t.prob.into()),
        N(t.nonce.into()),
        N(t.expires.into()),
        Value::b32(&t.receipt),
        Value::b32(&t.rand),
        N(0),
        Value::Bytes(t.sig),
    ]);
    send(&mut s, &env, &who, 2, 0x101b, vec![L(vec![ticket])]);
    assert_eq!(money::balance(&s, H::PayerDeposit, &d, &cur).unwrap(), funds - ONE);
    // The wallet has only the exit reserve left after paying for another operation.
    let owner = address_word(&payer.address());
    let leave_reserve = |s: &mut State| {
        let left = money::balance(s, H::Address, &owner, &cur).unwrap();
        money::debit(s, H::Address, &owner, &cur, left - ONE / 100).unwrap();
        money::credit(s, H::Address, &provider, &cur, left - ONE / 100).unwrap();
    };
    leave_reserve(&mut s);
    send(&mut s, &env, &payer, 1, 0x1019, vec![Value::b32(&d)]);
    env.block.time_ms += 7 * DAY;
    send(&mut s, &env, &payer, 2, 0x101a, vec![Value::b32(&d)]);
    assert_eq!(money::balance(&s, H::PayerDeposit, &d, &cur).unwrap(), 0);
    assert_eq!(money::balance(&s, H::TicketReserve, &d, &cur).unwrap(), 0);
    assert!(money::balance(&s, H::Address, &owner, &cur).unwrap() >= funds);
    let open = chain_tx::ops::Op::ChannelOpen(chain_tx::ai_channels::ChannelOpen {
        provider,
        amount: ONE,
        expires_at: env.block.time_ms + 10 * DAY,
        key_type: 2,
        key: signer.public_key(),
    });
    let open_id = send(&mut s, &env, &payer, 3, 0x1010, open.to_value().as_struct().unwrap().to_vec());
    let ch = chain_tx::ai_channels::channel_id(&open_id);
    let id = Value::b32(&ch);
    let new_expiry = env.block.time_ms + 11 * DAY;
    send(
        &mut s,
        &env,
        &payer,
        4,
        0x1011,
        vec![id.clone(), N(ONE), N(new_expiry.into()), N((new_expiry / 1000).into())],
    );
    let other = SessionKey::from_seed(b"alternate payment key");
    let add = S(vec![N(2), Value::b32(&other.public_key()), N(0), N(0), N(0)]);
    send(&mut s, &env, &payer, 5, 0x1016, vec![N(1), id.clone(), L(vec![add]), L(vec![N(0)])]);
    assert_eq!(money::balance(&s, H::Channel, &ch, &cur).unwrap(), 2 * ONE);
    leave_reserve(&mut s);
    send(&mut s, &env, &payer, 6, 0x1014, vec![id]);
    env.block.time_ms += 9 * DAY;
    settle(&mut s, &env);
    assert_eq!(money::balance(&s, H::Bond, &provider, &cur).unwrap(), ONE);
    assert_eq!(money::balance(&s, H::Channel, &ch, &cur).unwrap(), 0);
    assert!(money::balance(&s, H::Address, &owner, &cur).unwrap() >= 2 * ONE);
    send(&mut s, &env, &who, 3, 0x1007, vec![]);
    env.block.time_ms += 16 * DAY;
    settle(&mut s, &env);
    assert_eq!(money::balance(&s, H::Bond, &provider, &cur).unwrap(), 0);
}

fn seed(s: &mut State, cur: B32) -> (Wallet, Wallet) {
    let who = Wallet::from_seed(b"payment provider");
    let payer = Wallet::from_seed(b"payment buyer");
    let provider = address_word(&who.address());
    let owner = address_word(&payer.address());

    typed::put(
        s,
        &keys::identity_import(),
        &IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    typed::put(
        s,
        &keys::provider(&provider),
        &Provider { version: 1, status: 1, offers: 1, keys: vec![0], ..Provider::default() },
    )
    .unwrap();
    typed::put(
        s,
        &keys::serving_key(&provider, 0),
        &typed::ServingKey { public_key: [5; 32], active_from: 1, retired_at: 0 },
    )
    .unwrap();
    for w in [owner, provider] {
        money::credit(s, H::Address, &w, &cur, 1000 * ONE).unwrap();
    }
    (who, payer)
}

fn before() -> Rules {
    let mut r = Rules::v1([0x43; 32]);
    for v in 1..=18 {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(p) = chain_tx::versions::entry_params(v) {
            r.apply_params(&p).unwrap();
        }
    }
    r.eth_start = chain_tx::schedule::TEST_ETH_START;
    assert!(r.runs(0x1010, 1));
    assert!(!r.runs(0x1006, 1));
    r
}

/// Exercise balances that have neither payment slots nor a tracked total
/// and whose original settlement item remains in the old expiry queue.
#[test]
fn old_wallets_and_settlements_cross_the_rule_boundary() {
    use chain_exec::handlers::ai_payments::bond;
    use chain_tx::ai_channels::{channel_id, ChannelOpen};
    let old = Params::lone(before());
    let new = Params::lone(Rules::rule19_devnet([0x43; 32]));
    let cur = old.currency_asset;
    assert_eq!(new.currency_asset, cur);
    let mut s = State::new();
    let (who, payer) = seed(&mut s, cur);
    let provider = address_word(&who.address());
    let buyer = address_word(&payer.address());
    let mut e = Env {
        params: &old,
        block: Block { height: 9, time_ms: NOW },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let signer = SessionKey::from_seed(b"existing payment key");
    let open = chain_tx::ops::Op::ChannelOpen(ChannelOpen {
        provider,
        amount: 2 * ONE,
        expires_at: NOW + 4 * DAY,
        key_type: 2,
        key: signer.public_key(),
    });
    let body = open.to_value();
    let first = channel_id(&send(&mut s, &e, &payer, 0, 0x1010, body.as_struct().unwrap().to_vec()));
    let second = channel_id(&send(&mut s, &e, &payer, 1, 0x1010, body.as_struct().unwrap().to_vec()));
    // The buyer signed the voucher before the rule changed.
    let mut claim = chain_tx::ai_channels::ChannelClaim {
        channel_id: first,
        cumulative: ONE,
        increase: ONE,
        seq: 1,
        last_receipt: [0; 32],
        issued_at: NOW,
        signature: vec![],
    };
    let hash = chain_tx::ai_channels::voucher_digest(&old.network_id, &provider, &claim).unwrap();
    claim.signature = signer.sign(&hash).to_vec();
    e.params = &new;
    e.block.height += 1;
    e.block.time_ms += DAY;
    let exit_time = e.block.time_ms;
    send(&mut s, &e, &who, 0, 0x1006, vec![N(ONE)]);
    let until = NOW + 7 * DAY;
    send(&mut s, &e, &payer, 2, 0x1011, vec![Value::b32(&second), N(ONE), N(until.into()), N((until / 1000).into())]);
    // This is the pre-migration policy. The four existing units still
    // settle but only the new unit is in the exposure counter.
    let b = bond(&s, &provider, &cur).unwrap();
    assert_eq!(b.exposure, ONE);
    assert_eq!(money::balance(&s, H::Channel, &first, &cur).unwrap(), 2 * ONE);
    assert_eq!(money::balance(&s, H::Channel, &second, &cur).unwrap(), 3 * ONE);
    // A claim signed earlier and posted now pays exactly once, leaving
    // just the unpaid remainder for the original settlement.
    let claim = chain_tx::ops::Op::ChannelClaim(claim).to_value();
    let mut claimed = s.copy_full();
    send(&mut claimed, &e, &who, 1, 0x1012, claim.as_struct().unwrap().to_vec());
    assert_eq!(money::balance(&claimed, H::Channel, &first, &cur).unwrap(), ONE);
    assert_eq!(bond(&claimed, &provider, &cur).unwrap().exposure, ONE);
    send(&mut s, &e, &who, 1, 0x1007, vec![]);
    let due = exit_time + 15 * DAY;
    let b = bond(&s, &provider, &cur).unwrap();
    assert_eq!(b.exit_at, due);
    assert_eq!(b.status, 4);
    let key = typed::get::<typed::ServingKey, _>(&s, &keys::serving_key(&provider, 0)).unwrap();
    assert_eq!(key.retired_at, exit_time + (3_600_000 - exit_time % 3_600_000));
    let prior = money::balance(&s, H::Address, &buyer, &cur).unwrap();
    e.block.time_ms = NOW + 6 * DAY;
    settle(&mut claimed, &e);
    assert_eq!(money::balance(&claimed, H::Address, &buyer, &cur).unwrap(), prior + ONE);
    assert_eq!(money::balance(&claimed, H::Channel, &first, &cur).unwrap(), 0);
    settle(&mut s, &e);
    assert_eq!(money::balance(&s, H::Address, &buyer, &cur).unwrap(), prior + 2 * ONE);
    assert_eq!(money::balance(&s, H::Channel, &first, &cur).unwrap(), 0);
    assert_eq!(money::balance(&s, H::Channel, &second, &cur).unwrap(), 3 * ONE);
    e.block.time_ms = NOW + 9 * DAY;
    settle(&mut s, &e);
    assert_eq!(money::balance(&s, H::Address, &buyer, &cur).unwrap(), prior + 5 * ONE);
    assert_eq!(money::balance(&s, H::Channel, &second, &cur).unwrap(), 0);
    assert_eq!(bond(&s, &provider, &cur).unwrap().exposure, 0);
    e.block.time_ms = due;
    assert!(items::run_queue(&mut s, &e, 10, 1_000_000).unwrap().ran.is_empty());
    assert_eq!(money::balance(&s, H::Bond, &provider, &cur).unwrap(), ONE);
    let prior = money::balance(&s, H::Address, &provider, &cur).unwrap();
    e.block.time_ms = (due / DAY + 1) * DAY;
    settle(&mut s, &e);
    assert_eq!(bond(&s, &provider, &cur).unwrap().status, 5);
    assert_eq!(money::balance(&s, H::Address, &provider, &cur).unwrap(), prior + ONE);
    assert_eq!(money::balance(&s, H::Bond, &provider, &cur).unwrap(), 0);
}

#[test]
fn deposit_decides_before_the_ticket_expires() {
    use chain_exec::halt_clock;
    use chain_state::queue;
    let r = chain_tx::actions::rules(&Rules::v1(chain_tx::actions::NET));
    assert!(chain_tx::ai_payments::extended(&r));
    let mut s = State::new();
    let p = Params::lone(r);
    let mut env = Env {
        params: &p,
        block: Block { height: 9, time_ms: NOW },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let cur = p.currency_asset;
    let (who, payer) = seed(&mut s, cur);
    let provider = address_word(&who.address());
    send(&mut s, &env, &who, 0, 0x1006, vec![N(2 * ONE)]);
    send(&mut s, &env, &who, 1, 0x1008, vec![N(ONE)]);
    let signer = SessionKey::from_seed(b"payment key");
    let expires = NOW + 40 * DAY;
    let key =
        S(vec![N(2), Value::b32(&signer.public_key()), N(expires.into()), N(70 * ONE), N((expires / 1000).into())]);
    let funds = if cur == chain_tx::ids::asset_fake6529() { 49 * ONE } else { 50 * ONE };
    use chain_exec::handlers::ai_payments::legacy as migration;
    let funding =
        vec![Value::b32(&[0; 32]), Value::b32(&cur), N(funds), N(ONE), L(vec![key]), L(vec![Value::b32(&provider)])];
    assert!(migration::converting(&s, &p.rules).unwrap());
    expect_tx(&mut s, &env, &payer, 0, 0x1018, funding.clone(), 0x305c);
    let mut turns = 0;
    loop {
        turns += 1;
        assert!(turns <= 400);
        env.block.time_ms += 30000;
        env.block.height += 1;
        let report = migration::run(&mut s, &env, migration::LIMIT).unwrap();
        assert!(report.steps > 0 && report.work > 0 && report.work <= migration::LIMIT);
        if report.finished {
            break;
        }
    }
    let funded = env.block.time_ms;
    println!("INDEX|{turns}|{funded}");
    assert!(!migration::converting(&s, &p.rules).unwrap());
    let id = send(&mut s, &env, &payer, 1, 0x1018, funding);
    let d = chain_tx::ids::object_id(&id, 0, 0x120b);
    let mut t = chain_tx::ai_payments::Ticket {
        id: d,
        provider,
        face: funds + ONE / 2,
        minimum: ONE,
        prob: 1 << 62,
        nonce: 0,
        expires: NOW + 2 * DAY,
        receipt: [3; 32],
        rand: [4; 32],
        index: 0,
        sig: vec![],
    };
    for nonce in 1..100 {
        t.nonce = nonce;
        t.sig = signer.sign(&t.digest(&p.network_id)).to_vec();
        if t.wins() {
            break;
        }
    }
    assert!(t.wins());
    let ticket = S(vec![
        Value::b32(&d),
        Value::b32(&provider),
        N(t.face),
        N(t.minimum),
        N(t.prob.into()),
        N(t.nonce.into()),
        N(t.expires.into()),
        Value::b32(&t.receipt),
        Value::b32(&t.rand),
        N(0),
        Value::Bytes(t.sig.clone()),
    ]);
    send(&mut s, &env, &who, 2, 0x101b, vec![L(vec![ticket])]);

    let owner = address_word(&payer.address());
    let decision = queue::AI_DECIDING;
    let reclaim = queue::AI_RECLAIM;
    let deposit_key = [&keys::family::DEPOSIT_ESCROW.to_be_bytes()[..], &cur, &d].concat();
    let used_key = [&keys::family::REDEEMED_TICKET.to_be_bytes()[..], &cur, &t.digest(&p.network_id)].concat();
    assert!(s.get(&used_key).unwrap().is_some());
    assert!(s.get(&deposit_key).unwrap().is_some());
    assert_eq!(money::balance(&s, H::PayerDeposit, &d, &cur).unwrap(), 0);
    assert_eq!(money::balance(&s, H::TicketReserve, &d, &cur).unwrap(), ONE / 2);
    assert_eq!(queue::head(&s, decision).unwrap().pending, 1);
    assert_eq!(queue::head(&s, reclaim).unwrap().pending, 1);
    let buyer = money::balance(&s, H::Address, &owner, &cur).unwrap();
    let vendor = money::balance(&s, H::Address, &provider, &cur).unwrap();
    for (q, kind, due, width) in [(decision, 0x0f3b, funded + DAY, 3_600_000), (reclaim, 0x0f53, NOW + 2 * DAY, DAY)] {
        let close = (due / width + 1) * width;
        let apply = |s: &mut dyn chain_state::state::StateWrite, e: &Env<'_>| {
            if q == decision {
                halt_clock::deadlines(s, e, 100_000_000)
            } else {
                halt_clock::reclaim(s, e, 100_000_000)
            }
        };
        let item = queue::item(&s, q, due / width, 0).unwrap();
        assert_eq!((item.kind, item.due_time), (kind, due));
        for at in [due - 1, due, close - 1] {
            env.block.time_ms = at;
            assert!(apply(&mut s, &env).unwrap().ran.is_empty());
            assert!(s.get(&used_key).unwrap().is_some());
            assert_eq!(s.get(&deposit_key).unwrap().is_some(), q == decision);
        }
        env.block.time_ms = close;
        replay(&mut s, |view| {
            let mut overlay = Overlay::new(view);
            let r = apply(&mut overlay, &env).unwrap();
            assert_eq!(r.ran, vec![(due / width, 0)]);
            assert_eq!(r.work, 80_000);
            (r, overlay.into_diff())
        });
        assert_eq!(queue::head(&s, q).unwrap().pending, 0);
        assert!(s.get(&deposit_key).unwrap().is_none());
        assert_eq!(s.get(&used_key).unwrap().is_some(), q == decision);
        assert_eq!(money::balance(&s, H::Address, &owner, &cur).unwrap(), buyer + ONE / 2);
        assert_eq!(money::balance(&s, H::Address, &provider, &cur).unwrap(), vendor);
        assert_eq!(money::balance(&s, H::TicketReserve, &d, &cur).unwrap(), 0);
        let settled = s.roots();
        assert!(apply(&mut s, &env).unwrap().ran.is_empty());
        assert_eq!(s.roots(), settled);
        println!("PAYEND|{kind:04X}|{q}|{due}|{close}|80000|deposit_decides_before_the_ticket_expires");
    }
}
