pub(crate) mod settled;
use super::*;
use crate::{
    fees::{BlockFees, FeeRules, FeeStep},
    handlers::{
        self,
        testkit::{self, cx, BLOCK},
    },
    money,
    params::{Block, Params},
    tx, TxOutcome,
};
use chain_state::{keys::HolderKind, records, Overlay, State};
use chain_tx::{
    champions::PRINCIPAL_CHAMPION,
    envelope::SignedTx,
    header::TxHeader,
    ids,
    rules::Rules,
    schema::Value,
    sig::Native,
    testing::{SessionKey, Wallet},
};
use Value::{Bytes, Struct, Uint as U};
const ID: B32 = [1; 32];
const RUNNER: B32 = [2; 32];
const FOUNDER: B32 = [3; 32];
const RECIPIENT: B32 = [4; 32];
const PAYER: B32 = [5; 32];
const FILER: B32 = [6; 32];
const WHEN: u64 = BLOCK.time_ms;
const NOW: u64 = WHEN + MINUTE;
const DUE: u64 = NOW + DAY;
const MAX: u128 = 100_000_000_000_000_000_000;

fn profile(version: u32) -> Params {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=version {
        r.version = n;
        r.define(chain_tx::versions::definition(n).unwrap());
        if let Some(entry) = chain_tx::versions::entry_params(n) {
            r.apply_params(&entry).unwrap()
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20_810
    }
    assert_eq!(r.joint_19(), version >= 19);
    Params::lone(r)
}
fn at(t: u64) -> Block {
    Block { time_ms: t, ..BLOCK }
}
fn wallet(who: &B32) -> Wallet {
    Wallet::from_seed(who)
}
fn service(who: &B32) -> SessionKey {
    SessionKey::from_seed(&[who[0], 81])
}
struct Live(Vec<crate::consensus::RosterEntry>);
impl crate::consensus::RosterLists for Live {
    fn len(&self, _day: u32) -> Result<u32, crate::error::ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _day: u32, i: u32) -> Result<crate::consensus::RosterEntry, crate::error::ExecError> {
        Ok(self.0[i as usize])
    }
}
fn live() -> Live {
    let mut rows = Vec::new();
    for i in 1..=32u8 {
        let pubkey = [i; 48];
        rows.push(crate::consensus::RosterEntry {
            key_id: chain_tx::consensus::validator_key_id(&pubkey),
            pubkey,
            account: wallet(&[163 + i; 32]).key_id(),
            weight: 1,
            active: true,
            first: false,
        });
    }
    rows.sort_by_key(|m| m.key_id);
    Live(rows)
}
fn actor(s: &mut State, who: B32) {
    let w = wallet(&who);
    let addr = w.address();
    let p = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        anchor: addr,
        wallets: 1,
        flags: if who == ID { PRINCIPAL_CHAMPION } else { 0 },
        ..Default::default()
    };
    typed::put(s, &keys::principal(&who), &p).unwrap();
    typed::put(
        s,
        &keys::address_binding(&addr),
        &typed::AddressBinding { principal_id: who, via: 1, ..Default::default() },
    )
    .unwrap();
    typed::put(s, &keys::bound_at(&who, 0), &typed::BoundAt { address: addr }).unwrap();
}
fn header(p: &Params, who: &B32) -> TxHeader {
    TxHeader {
        rule_version: p.rules.version,
        key_type: 1,
        key_id: wallet(who).key_id(),
        principal: *who,
        fee_mode: 3,
        max_fee: MAX,
        expires_at: DUE,
        ..Default::default()
    }
}
fn invoke(s: &mut State, p: &Params, who: B32, t: u64, operation: u16, body: &Value, tid: &B32) -> Result<(), Fail> {
    let h = header(p, &who);
    let w = Signer::Wallet { address: wallet(&who).address() };
    let b = at(t);
    let lists = live();
    let context = Cx { block: &b, tx_id: tid, rosters: &lists, ..cx(&h, &w, p) };
    let mut o = Overlay::new(&*s);
    if operation == wire::CODE {
        handlers::champion_governance::run(&mut o, &context, operation, body)?;
    } else {
        handlers::champion_lifecycle::run(&mut o, &context, operation, body)?;
    }
    s.apply(&o.into_diff()).unwrap();
    Ok(())
}

fn form(mode: u8, source: u8, digest: B32, ticket: B32, evidence: Vec<u8>) -> Value {
    let (bps, quantity, cap, expires) = if mode == wire::REQUEST { (10_000, 1, MAX * 4, DUE) } else { (0, 0, 0, 0) };
    Struct(vec![
        Value::b32(&ID),
        U(mode.into()),
        U(source.into()),
        Value::b32(&digest),
        Value::b32(&ticket),
        U(bps),
        U(quantity),
        U(cap),
        U(expires.into()),
        Bytes(evidence),
    ])
}
fn edit(v: &Value, i: usize, value: Value) -> Value {
    let mut fields = v.as_struct().unwrap().to_vec();
    fields[i] = value;
    Struct(fields)
}
fn volunteer(s: &mut State, p: &Params, who: B32) {
    actor(s, who);
    handlers::champion_lifecycle::service::signed_runner(
        s,
        p,
        ID,
        who,
        service(&who).public_key(),
        u32::try_from(WHEN / DAY).unwrap(),
    );
    let join = form(wire::JOIN, 0, ZERO32, ZERO32, vec![0; 2]);
    invoke(s, p, who, WHEN, wire::CODE, &join, &[8; 32]).unwrap();
    assert!(invoke(s, p, who, WHEN, wire::CODE, &join, &[8; 32]).is_err());
}

fn fixture(version: u32, n: u8) -> (Params, State, B32, Vec<u8>) {
    fixture_with_committee(version, n, false)
}
fn fixture_with_committee(version: u32, n: u8, rotation: bool) -> (Params, State, B32, Vec<u8>) {
    fixture_path(version, n, rotation, 0)
}
fn fixture_path(version: u32, n: u8, rotation: bool, depth: u32) -> (Params, State, B32, Vec<u8>) {
    assert!(depth <= wire::MAX_PATH);
    let p = profile(version);
    assert!(p.rules.accepts_op(wire::CODE, 1), "missing reviewer operation under rule {version}");
    let mut s = State::new();
    for who in [ID, FOUNDER, RECIPIENT, PAYER, FILER, RUNNER] {
        actor(&mut s, who)
    }
    typed::put(&mut s, &keys::champion(&ID), &Champion { founder: FOUNDER, ..Default::default() }).unwrap();
    use crate::handlers::champion_governance::authority;
    let when = if rotation { NOW - chain_tx::champion_keys::CHAMPION_TERM_MS } else { WHEN - DAY };
    let rel = typed::ChampionRelease { slot: when / u64::from(p.rules.slot_ms), time_ms: when };
    typed::put(&mut s, &keys::champion_release(&ID), &rel).unwrap();
    if rotation {
        let mut members = Vec::new();
        for i in 100..196u8 {
            let who = [i; 32];
            actor(&mut s, who);
            members.push(wallet(&who).key_id());
        }
        authority::test_review_term(&mut s, p.network_id, ID, when, 0, &members[..32]);
        authority::test_review_term(&mut s, p.network_id, ID, NOW, 1, &members[32..64]);
    } else {
        let members = [[9; 32], [10; 32], [11; 32]];
        for who in members {
            actor(&mut s, who);
        }
        authority::test_review_term(&mut s, p.network_id, ID, when, 0, &members);
    }
    for i in 0..n {
        volunteer(&mut s, &p, [20 + i; 32])
    }
    let a = Act {
        runner: RUNNER,
        auditor: ZERO32,
        wake: WHEN / DAY,
        index: 1,
        mandate: 0,
        kind: 1,
        recipient: RECIPIENT,
        amount: 17,
        leaf: [0xcc; 32],
        expires: WHEN + 1000,
    };
    let d = a.digest(&p.network_id, &p.currency_asset, &ID, 1);
    track_wake(&mut s, &ID, &d, &a, WHEN).unwrap();
    write(&mut s, &KeyBuilder::new(0xe155).b32(&ID).u64(a.wake).u16(1).build(), &d).unwrap();
    let addr = [0x99; 20];
    let poster = address_word(&addr);
    let h = TxHeader {
        rule_version: version,
        principal: ZERO32,
        key_type: 1,
        key_id: poster,
        fee_mode: 3,
        ..Default::default()
    };
    let signer = Signer::PreIdentity { address: addr };
    let at_post = at(NOW);
    let context = Cx { block: &at_post, ..cx(&h, &signer, &p) };
    let leaf = wire::leaf(&p.network_id, &ID, a.wake, &d, &a.leaf);
    let mut node = leaf;
    let path = (1..=depth).map(|n| [n as u8; 32]).collect::<Vec<_>>();
    for peer in &path {
        node = Abi::tagged("6529.MerkleNode.v1").bytes32(&node).bytes32(peer).hash();
    }
    let count = 1u128 << depth;
    let root = Abi::tagged("6529.AI.ChampionRoot.v1").uint(count).bytes32(&node).hash();
    let batch = Struct(vec![
        U(3),
        U((WHEN / MINUTE).into()),
        U(2),
        U(65535),
        Value::b32(&root),
        U(count),
        U(0),
        U(0),
        Bytes(vec![]),
    ]);
    champion_anchor::run(&mut s, &context, &batch).unwrap();
    let mut q = p.currency_asset.to_vec();
    q.extend(1u32.to_be_bytes());
    q.extend(a.wake.to_be_bytes());
    q.extend(a.index.to_be_bytes());
    q.extend(a.recipient);
    q.extend(a.amount.to_be_bytes());
    q.extend(a.leaf);
    q.extend(a.mandate.to_be_bytes());
    q.extend(a.expires.to_be_bytes());
    q.extend(poster);
    q.extend(0u32.to_be_bytes());
    q.extend(path.concat());
    (p, s, d, q)
}

fn open(s: &mut State, p: &Params, digest: B32, q: &[u8], source: u8, ticket: B32) -> Consent {
    let request = form(wire::REQUEST, source, digest, ZERO32, q.to_vec());
    invoke(s, p, PAYER, NOW, wire::CODE, &request, &ticket).unwrap();
    assert!(invoke(s, p, PAYER, NOW, wire::CODE, &request, &[99; 32]).is_err());
    let next = form(wire::NEXT, source, digest, ticket, vec![]);
    let f = wire::parse(&next).unwrap();
    loop {
        let a = Consent::load(s, &f).unwrap();
        if a.status == READY {
            return a;
        }
        assert!(invoke(s, p, FILER, NOW, wire::CODE, &next, &[72; 32]).is_err());
        invoke(s, p, PAYER, NOW, wire::CODE, &next, &[72; 32]).unwrap();
    }
}

fn report(s: &mut State, p: &Params, digest: B32, a: &Consent, source: u8, verdict: u8) -> (Value, Vec<Seat>) {
    let f = wire::parse(&form(wire::NEXT, source, digest, a.ticket, vec![])).unwrap();
    let mix = [0x79; 32];
    records::write(s, &keys::randao_mix(a.epoch), vec![Value::b32(&mix)]).unwrap();
    let (ctx, seats) = draw(s, &p.network_id, &mix, a, &f).unwrap();
    let r = wire::Report { verdict, reasons: [0x44; 32], signatures: vec![] };
    let mut proof = vec![verdict];
    proof.extend(r.reasons);
    for (i, m) in seats.iter().enumerate() {
        let sig = service(&m.who).sign(&r.message(&p.network_id, p.rules.version, &f, &ctx, &m.who, i));
        proof.extend(sig);
    }
    (form(wire::FILE, source, digest, a.ticket, proof), seats)
}

fn now(p: &Params) -> u64 {
    NOW + 3 * u64::from(p.rules.slots_per_epoch) * u64::from(p.rules.slot_ms)
}

#[test]
fn sampled_breach_is_scoped_and_does_not_reverse_the_payment() {
    for version in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let (p, mut s, d, q) = fixture(version, 11);
        let a = open(&mut s, &p, d, &q, wire::WAKE, [30; 32]);
        assert_eq!((a.eligible, a.scan, a.balance), (11, 11, 2 * MAX));
        let (proof, chosen) = report(&mut s, &p, d, &a, wire::WAKE, wire::BREACH);
        let time = now(&p);
        let fixed = s.roots();
        assert!(invoke(&mut s, &p, FILER, NOW, wire::CODE, &proof, &[34; 32]).is_err());
        assert_eq!(s.roots(), fixed);
        invoke(&mut s, &p, FILER, time, wire::CODE, &proof, &[34; 32]).unwrap();
        assert!(pool_bar(&s, &ID, &RUNNER));
        assert!(!pool_bar(&s, &[0xde; 32], &RUNNER));
        assert!(!pool_bar(&s, &ID, &chosen[0].who));
        assert!(paused(&s, &ID, 1, time + 7 * DAY - 1).unwrap());
        assert!(!paused(&s, &ID, 1, time + 7 * DAY).unwrap());
        assert!(!paused(&s, &ID, 2, time + 7 * DAY - 1).unwrap());
        assert_eq!(
            read(&s, &KeyBuilder::new(0xe155).b32(&ID).u64(WHEN / DAY).u16(1).build()).unwrap(),
            Some(d.to_vec())
        );
        let final_root = s.roots();
        assert!(invoke(&mut s, &p, FILER, time, wire::CODE, &proof, &[35; 32]).is_err());
        assert_eq!(s.roots(), final_root);
    }
}
fn pool_bar(s: &State, id: &B32, who: &B32) -> bool {
    barred_for(s, id, who).unwrap()
}

#[test]
fn two_independent_rechecks_need_a_real_approval() {
    let (p, mut s, d, q) = fixture(19, 6);
    let check = form(wire::REQUEST, wire::RECHECK, d, ZERO32, q.clone());
    assert!(invoke(&mut s, &p, PAYER, NOW, wire::CODE, &check, &[55; 32]).is_err());
    let a = open(&mut s, &p, d, &q, wire::WAKE, [30; 32]);
    let (approve, initial) = report(&mut s, &p, d, &a, wire::WAKE, wire::APPROVE);
    let time = now(&p);
    invoke(&mut s, &p, FILER, time, wire::CODE, &approve, &[75; 32]).unwrap();
    invoke(&mut s, &p, PAYER, time, wire::CODE, &check, &[55; 32]).unwrap();
    let body = form(wire::NEXT, wire::RECHECK, d, [55; 32], vec![]);
    let a = Consent::load(&s, &wire::parse(&body).unwrap()).unwrap();
    let (reject, others) = report(&mut s, &p, d, &a, wire::RECHECK, wire::REJECT);
    assert_eq!(others.len(), 2);
    assert_ne!(others[0].who, others[1].who);
    assert!(!others.contains(&initial[0]));
    let mut raw = reject.as_struct().unwrap()[9].as_bytes().unwrap().to_vec();
    raw.copy_within(33..97, 97);
    assert!(wire::parse(&edit(&reject, 9, Bytes(raw))).is_err());
    let time = time + (time - NOW);
    invoke(&mut s, &p, FILER, time, wire::CODE, &reject, &[76; 32]).unwrap();
    assert!(pool_bar(&s, &ID, &initial[0].who));
    assert!(!pool_bar(&s, &ID, &RUNNER));
    assert!(!paused(&s, &ID, 1, time).unwrap());
}

#[test]
fn planted_test_requires_the_drawn_reviewers_own_explicit_approval() {
    for verdict in [wire::APPROVE, wire::REJECT] {
        let (p, mut s, d, q) = fixture(19, 4);
        let a = open(&mut s, &p, d, &q, wire::PLANT, [32; 32]);
        let (proof, seat) = report(&mut s, &p, d, &a, wire::PLANT, verdict);
        let other = edit(&proof, 2, U(wire::WAKE.into()));
        assert!(invoke(&mut s, &p, FILER, now(&p), wire::CODE, &other, &[36; 32]).is_err());
        let raw = proof.as_struct().unwrap()[9].as_bytes().unwrap().to_vec();
        let mut changed = raw.clone();
        changed[0] = if verdict == wire::APPROVE { wire::REJECT } else { wire::APPROVE };
        assert!(invoke(&mut s, &p, FILER, now(&p), wire::CODE, &edit(&proof, 9, Bytes(changed)), &[36; 32]).is_err());
        invoke(&mut s, &p, FILER, now(&p), wire::CODE, &proof, &[36; 32]).unwrap();
        assert_eq!(pool_bar(&s, &ID, &seat[0].who), verdict == wire::APPROVE);
        assert!(!pool_bar(&s, &ID, &RUNNER));
    }
}

fn seed_fee(s: &mut State, p: &Params, who: &B32) {
    let w = wallet(who);
    crate::champions::prove(s, &w.address()).unwrap();
    let done = typed::IdentityImport { file_hash: [1; 32], count: 4, next: 4, start_ms: 0, done_height: 2 };
    let waves = typed::WavesImport { file_hash: [2; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(s, &keys::identity_import(), &done).unwrap();
    typed::put(s, &keys::waves_import(), &waves).unwrap();
    money::credit(s, HolderKind::Address, &w.key_id(), &p.currency_asset, 12 * MAX).unwrap();
}
fn signed(p: &Params, who: &B32, nonce: u64, body: Value, t: u64) -> SignedTx {
    let signer = wallet(who);
    let mut tx = SignedTx {
        network_id: p.network_id,
        header: TxHeader {
            nonce,
            not_before: t - 1,
            expires_at: t + 60_000,
            max_work: p.rules.max_tx_work,
            ..header(p, who)
        },
        op_type: wire::CODE,
        op_version: 1,
        body,
        signatures: vec![],
    };
    tx.signatures.push(signer.entry(&tx.tx_id().unwrap()));
    tx
}
fn charged(s: &mut State, p: &Params, t: u64, tx: &SignedTx, expected: u16) -> B32 {
    let block = at(t);
    let env = Env { block, params: p, ..testkit::env() };
    let bytes = tx.encode().unwrap();
    let (a, signers) = tx::admit_signed_at(s, &bytes, &p.rules, &block, &Native).unwrap();
    let id = tx.tx_id().unwrap();
    assert_eq!(id, a.tx_id);
    assert_eq!((a.op.code(), a.op.version()), (wire::CODE, 1));
    assert!(SignedTx::decode_admitted(&bytes, &profile(18).rules).is_err());
    let reserve = chain_tx::work::admission_op_work(&a.op, &p.rules).unwrap();
    assert!(reserve < p.rules.max_tx_work);
    let rates = FeeRules::v1();
    let fees = BlockFees {
        fee_rules: &rates,
        base_fees: rates.first_base_fees(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, signers.fee_allowance, &p.rules);
    let root = s.roots();
    let outcome = tx::execute_charged_in(s, &env, &live(), &a, &signers.cosigners, &[], &step).unwrap();
    let TxOutcome::Executed(result) = outcome else { panic!("expected a metered action") };
    assert_eq!(root, s.roots());
    assert_eq!(result.code, expected);
    let terms = step.terms().unwrap();
    let fee = result.fee.unwrap();
    assert_eq!(fee, terms.charge(result.ru_used, result.code).unwrap());
    assert!(fee.charge > 0 && fee.charge <= tx.header.max_fee);
    let op = wire::parse(&tx.body).unwrap();
    let bound = chain_tx::champion_governance::state_bytes(wire::CODE).unwrap();
    assert!(result.handler_bytes <= bound);
    assert!(result.op_work <= reserve, "actual {} exceeds reserve {reserve}", result.op_work);
    assert!(result.op_work >= chain_tx::champion_governance::op_work(wire::CODE).unwrap());
    if expected != codes::OK {
        assert_eq!(result.handler_bytes, 0);
    }
    eprintln!(
        "finding v{} action={} source={} outcome={} op={} bytes={} ru={} paid={}",
        p.rules.version,
        op.action,
        op.source,
        expected,
        result.op_work,
        result.handler_bytes,
        result.ru_used,
        fee.charge
    );
    let balance = |state: &State, k: HolderKind, who: &B32| money::balance(state, k, who, &p.currency_asset).unwrap();
    let payer = &tx.header.key_id;
    let pool = crate::fees::fee_pool();
    let before = balance(s, HolderKind::Address, payer);
    let old_pool = balance(s, HolderKind::System, &pool);
    let champion = balance(s, HolderKind::Principal, &ID);
    let runner = balance(s, HolderKind::Principal, &RUNNER);
    let current_nonce = crate::nonce::expected(s, &tx.header.principal, payer, 0).unwrap();
    s.apply(&result.diff).unwrap();
    assert_eq!(before - balance(s, HolderKind::Address, payer), fee.charge);
    assert_eq!(balance(s, HolderKind::System, &pool) - old_pool, fee.charge);
    assert_eq!(balance(s, HolderKind::Principal, &ID), champion);
    assert_eq!(balance(s, HolderKind::Principal, &RUNNER), runner);
    assert_eq!(crate::nonce::expected(s, &tx.header.principal, payer, 0).unwrap(), current_nonce + 1);
    id
}

#[test]
fn signed_request_and_file_use_only_the_explicit_wallet_fees() {
    for v in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let (p, mut s, d, q) = fixture(v, 11);
        let (_, mut replay, _, _) = fixture(v, 11);
        for who in [PAYER, FILER] {
            seed_fee(&mut replay, &p, &who)
        }
        for who in [PAYER, FILER] {
            seed_fee(&mut s, &p, &who)
        }
        let next = |state: &State, who: &B32| crate::nonce::expected(state, who, &wallet(who).key_id(), 0).unwrap();
        let body = form(wire::REQUEST, wire::WAKE, d, ZERO32, q);
        let tx = signed(&p, &PAYER, next(&s, &PAYER), body.clone(), NOW);
        let ticket = charged(&mut s, &p, NOW, &tx, codes::OK);
        assert_eq!(charged(&mut replay, &p, NOW, &tx, codes::OK), ticket);
        assert_eq!(replay.roots(), s.roots());
        let cont = form(wire::NEXT, wire::WAKE, d, ticket, vec![]);
        let wrong = signed(&p, &FILER, next(&s, &FILER), cont.clone(), NOW);
        let right = signed(&p, &PAYER, next(&s, &PAYER), cont, NOW);
        for state in [&mut s, &mut replay] {
            charged(state, &p, NOW, &wrong, codes::KEY_NOT_BOUND);
            charged(state, &p, NOW, &right, codes::OK);
        }
        assert_eq!(replay.roots(), s.roots());
        let spent = money::balance(&s, HolderKind::Address, &wallet(&PAYER).key_id(), &p.currency_asset).unwrap();
        let f = wire::parse(&form(wire::NEXT, wire::WAKE, d, ticket, vec![])).unwrap();
        let a = Consent::load(&s, &f).unwrap();
        let (proof, _) = report(&mut s, &p, d, &a, wire::WAKE, wire::BREACH);
        let (other, _) = report(&mut replay, &p, d, &a, wire::WAKE, wire::BREACH);
        assert_eq!(proof, other);
        let time = now(&p);
        let filing = signed(&p, &FILER, next(&s, &FILER), proof.clone(), time);
        charged(&mut s, &p, time, &filing, codes::OK);
        charged(&mut replay, &p, time, &filing, codes::OK);
        assert_eq!(replay.roots(), s.roots());
        let duplicate = signed(&p, &FILER, next(&s, &FILER), proof, time);
        charged(&mut s, &p, time, &duplicate, codes::ALREADY_EXISTS);
        assert_eq!(
            money::balance(&s, HolderKind::Address, &wallet(&PAYER).key_id(), &p.currency_asset).unwrap(),
            spent
        );
        assert!(pool_bar(&s, &ID, &RUNNER));
    }
}

#[test]
fn payer_consent_is_exact_capped_revocable_and_expires() {
    let (p, mut s, d, q) = fixture(19, 11);
    let ticket = [51; 32];
    let original = form(wire::REQUEST, wire::WAKE, d, ZERO32, q);
    let roots = s.roots();
    for (field, value) in [
        (0, Value::b32(&[60; 32])),
        (2, U(99)),
        (3, Value::b32(&[61; 32])),
        (4, Value::b32(&[62; 32])),
        (5, U(0)),
        (5, U(10001)),
        (6, U(2)),
        (7, U(MAX - 1)),
        (8, U(u128::from(NOW))),
        (8, U(u128::from(NOW + KEEP + 1))),
    ] {
        let changed = edit(&original, field, value);
        assert!(invoke(&mut s, &p, PAYER, NOW, wire::CODE, &changed, &ticket).is_err());
        assert_eq!(s.roots(), roots);
    }
    let entry = edit(&original, 7, U(MAX));
    invoke(&mut s, &p, PAYER, NOW, wire::CODE, &entry, &ticket).unwrap();
    let roots = s.roots();
    let page = form(wire::NEXT, wire::WAKE, d, ticket, vec![]);
    let stop = form(wire::REVOKE, wire::WAKE, d, ticket, vec![]);
    for (who, op, t) in [(PAYER, &page, NOW), (FILER, &page, NOW), (FILER, &stop, NOW), (PAYER, &stop, DUE)] {
        assert!(invoke(&mut s, &p, who, t, wire::CODE, op, &[63; 32]).is_err());
        assert_eq!(s.roots(), roots);
    }
    invoke(&mut s, &p, PAYER, NOW, wire::CODE, &stop, &[64; 32]).unwrap();
    let roots = s.roots();
    assert!(invoke(&mut s, &p, PAYER, NOW, wire::CODE, &page, &[65; 32]).is_err());
    assert!(invoke(&mut s, &p, PAYER, NOW, wire::CODE, &stop, &[66; 32]).is_err());
    assert_eq!(s.roots(), roots);
    assert!(!pool_bar(&s, &ID, &RUNNER));
}

#[test]
fn late_unauthorized_or_replayed_report_cannot_win() {
    let (p, mut s, d, q) = fixture(19, 4);
    let a = open(&mut s, &p, d, &q, wire::WAKE, [30; 32]);
    let (proof, chosen) = report(&mut s, &p, d, &a, wire::WAKE, wire::REJECT);
    let t = now(&p);
    let roots = s.roots();
    for (field, value) in [
        (0, Value::b32(&[45; 32])),
        (2, U(wire::PLANT.into())),
        (3, Value::b32(&[42; 32])),
        (4, Value::b32(&[47; 32])),
        (5, U(1)),
    ] {
        assert!(invoke(&mut s, &p, FILER, t, wire::CODE, &edit(&proof, field, value), &[63; 32]).is_err());
    }
    assert!(invoke(&mut s, &p, FILER, DUE, wire::CODE, &proof, &[63; 32]).is_err());
    let mut raw = proof.as_struct().unwrap()[9].as_bytes().unwrap().to_vec();
    raw[1] ^= 1;
    assert!(invoke(&mut s, &p, FILER, t, wire::CODE, &edit(&proof, 9, Bytes(raw)), &[63; 32]).is_err());
    assert_eq!(s.roots(), roots);
    let m = &chosen[0];
    let k = keys::serving_key(&m.wallet, m.index);
    let key = typed::get::<typed::ServingKey, _>(&s, &k).unwrap();
    typed::put(&mut s, &k, &typed::ServingKey { retired_at: t, ..key.clone() }).unwrap();
    let roots = s.roots();
    assert!(invoke(&mut s, &p, FILER, t, wire::CODE, &proof, &[63; 32]).is_err());
    assert_eq!(s.roots(), roots);
    typed::put(&mut s, &k, &key).unwrap();
    let quit = form(wire::LEAVE, 0, ZERO32, ZERO32, vec![]);
    invoke(&mut s, &p, m.who, t, wire::CODE, &quit, &[49; 32]).unwrap();
    let roots = s.roots();
    assert!(invoke(&mut s, &p, FILER, t, wire::CODE, &proof, &[63; 32]).is_err());
    assert_eq!(s.roots(), roots);
    assert!(!pool_bar(&s, &ID, &RUNNER));
}

#[test]
fn separate_consents_share_the_exact_draw_and_at_most_one_finding() {
    for revoke in [false, true] {
        let (p, mut s, d, q) = fixture(19, 4);
        for who in [PAYER, FILER] {
            seed_fee(&mut s, &p, &who);
        }
        let next = |s: &State, who: &B32| crate::nonce::expected(s, who, &wallet(who).key_id(), 0).unwrap();
        let begin = form(wire::REQUEST, wire::WAKE, d, ZERO32, q);
        let start = signed(&p, &PAYER, next(&s, &PAYER), begin.clone(), NOW);
        let first = charged(&mut s, &p, NOW, &start, codes::OK);
        let f = wire::parse(&form(wire::NEXT, wire::WAKE, d, first, vec![])).unwrap();
        let a = Consent::load(&s, &f).unwrap();
        let (old, choices) = report(&mut s, &p, d, &a, wire::WAKE, wire::REJECT);
        if revoke {
            let undo = form(wire::REVOKE, wire::WAKE, d, first, vec![]);
            let stop = signed(&p, &PAYER, next(&s, &PAYER), undo, NOW);
            charged(&mut s, &p, NOW, &stop, codes::OK);
            assert_eq!(Consent::load(&s, &f).unwrap().status, REVOKED);
        }
        let prior = money::balance(&s, HolderKind::Address, &wallet(&PAYER).key_id(), &p.currency_asset).unwrap();
        let other = signed(&p, &FILER, next(&s, &FILER), begin, NOW + 1);
        let second = charged(&mut s, &p, NOW + 1, &other, codes::OK);
        assert_ne!(first, second);
        let g = wire::parse(&form(wire::NEXT, wire::WAKE, d, second, vec![])).unwrap();
        let b = Consent::load(&s, &g).unwrap();
        assert_eq!((a.roster, a.epoch, a.eligible), (b.roster, b.epoch, b.eligible));
        let (new, selected) = report(&mut s, &p, d, &b, wire::WAKE, wire::REJECT);
        assert_eq!(choices, selected);
        let time = now(&p);
        if revoke {
            assert!(invoke(&mut s, &p, FILER, time, wire::CODE, &old, &[9; 32]).is_err());
        }
        let replay = edit(&old, 4, Value::b32(&second));
        assert!(invoke(&mut s, &p, FILER, time, wire::CODE, &replay, &[9; 32]).is_err());
        let report = signed(&p, &FILER, next(&s, &FILER), new, time);
        charged(&mut s, &p, time, &report, codes::OK);
        let root = s.roots();
        assert!(invoke(&mut s, &p, FILER, time, wire::CODE, &old, &[11; 32]).is_err());
        assert_eq!(
            money::balance(&s, HolderKind::Address, &wallet(&PAYER).key_id(), &p.currency_asset).unwrap(),
            prior
        );
        assert_eq!(root, s.roots());
        assert!(pool_bar(&s, &ID, &RUNNER));
    }
}

#[test]
fn a_new_payer_can_finish_a_shared_scan_after_a_cancellation() {
    let (p, mut s, d, q) = fixture(19, 18);
    let begin = form(wire::REQUEST, wire::WAKE, d, ZERO32, q);
    let stop = form(wire::REVOKE, wire::WAKE, d, [40; 32], vec![]);
    invoke(&mut s, &p, PAYER, NOW, wire::CODE, &begin, &[40; 32]).unwrap();
    invoke(&mut s, &p, PAYER, NOW, wire::CODE, &stop, &[41; 32]).unwrap();
    invoke(&mut s, &p, FILER, NOW, wire::CODE, &begin, &[42; 32]).unwrap();
    let next = form(wire::NEXT, wire::WAKE, d, [42; 32], vec![]);
    let f = wire::parse(&next).unwrap();
    let a = Consent::load(&s, &f).unwrap();
    assert_eq!((a.scan, a.eligible, a.status, a.balance), (16, 16, OPEN, 3 * MAX));
    invoke(&mut s, &p, FILER, NOW, wire::CODE, &next, &[45; 32]).unwrap();
    let b = Consent::load(&s, &f).unwrap();
    assert_eq!((b.scan, b.eligible, b.status, b.balance), (18, 18, READY, 2 * MAX));
}

fn charge_from(s: &mut State, p: &Params, who: B32, body: Value, t: u64, expected: u16) -> B32 {
    let nonce = crate::nonce::expected(s, &who, &wallet(&who).key_id(), 0).unwrap();
    let tx = signed(p, &who, nonce, body, t);
    charged(s, p, t, &tx, expected)
}

#[test]
fn signed_roster_and_revoke_and_exhaustion_preserve_ordinary_fees() {
    for v in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let (p, mut s, d, q) = fixture(v, 9);
        let volunteer = [20; 32];
        for who in [PAYER, FILER, volunteer] {
            seed_fee(&mut s, &p, &who)
        }
        let leave = form(wire::LEAVE, 0, ZERO32, ZERO32, vec![]);
        let join = form(wire::JOIN, 0, ZERO32, ZERO32, vec![0; 2]);
        charge_from(&mut s, &p, volunteer, leave.clone(), NOW, codes::OK);
        charge_from(&mut s, &p, volunteer, leave, NOW, codes::NOT_FOUND);
        charge_from(&mut s, &p, volunteer, join.clone(), NOW, codes::OK);
        charge_from(&mut s, &p, volunteer, join, NOW, codes::ALREADY_EXISTS);
        assert_eq!(pool::head(&s, &ID).unwrap(), (11, 9));
        let b = edit(&form(wire::REQUEST, wire::WAKE, d, ZERO32, q), 7, U(MAX));
        let ticket = charge_from(&mut s, &p, PAYER, b, NOW, codes::OK);
        let page = form(wire::NEXT, wire::WAKE, d, ticket, vec![]);
        let stop = form(wire::REVOKE, wire::WAKE, d, ticket, vec![]);
        let f = wire::parse(&page).unwrap();
        let a = Consent::load(&s, &f).unwrap();
        assert_eq!((a.balance, a.scan, a.status), (0, 8, OPEN));
        charge_from(&mut s, &p, PAYER, page.clone(), NOW, codes::LIMIT);
        charge_from(&mut s, &p, FILER, stop.clone(), NOW, codes::KEY_NOT_BOUND);
        charge_from(&mut s, &p, PAYER, stop.clone(), NOW, codes::OK);
        charge_from(&mut s, &p, PAYER, stop, NOW, codes::ALREADY_EXISTS);
        charge_from(&mut s, &p, PAYER, page, NOW, codes::ALREADY_EXISTS);
        let a = Consent::load(&s, &f).unwrap();
        assert_eq!((a.balance, a.scan, a.status), (0, 8, REVOKED));
        assert!(read(&s, &outcome(&f, wire::WAKE)).unwrap().is_none());
        assert!(!pool_bar(&s, &ID, &RUNNER));
    }
}

#[test]
fn signed_three_sources_verify_target_and_roll_back_bad_reviewer_signatures() {
    for v in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let (p, mut s, d, q) = fixture(v, 8);
        for who in [PAYER, FILER] {
            seed_fee(&mut s, &p, &who)
        }
        let mut t = NOW;
        let mut prior = ZERO32;
        let watch = KeyBuilder::new(WATCH).b32(&ID).build();
        let mut expiry = None;
        for (source, verdict) in
            [(wire::WAKE, wire::APPROVE), (wire::RECHECK, wire::REJECT), (wire::PLANT, wire::APPROVE)]
        {
            let b = form(wire::REQUEST, source, d, ZERO32, q.clone());
            let ticket = charge_from(&mut s, &p, PAYER, b, t, codes::OK);
            let f = wire::parse(&form(wire::NEXT, source, d, ticket, vec![])).unwrap();
            let a = Consent::load(&s, &f).unwrap();
            assert_eq!(a.status, READY);
            let (proof, seats) = report(&mut s, &p, d, &a, source, verdict);
            t += now(&p) - NOW;
            assert!(t < DUE);
            assert_eq!(seats.len(), if source == wire::RECHECK { 2 } else { 1 });
            for i in 0..seats.len() {
                let mut altered = proof.as_struct().unwrap()[9].as_bytes().unwrap().to_vec();
                altered[33 + i * 64] ^= 1;
                let changed = edit(&proof, 9, Bytes(altered));
                charge_from(&mut s, &p, FILER, changed, t, 0x3112);
                assert!(read(&s, &outcome(&f, source)).unwrap().is_none());
                assert_eq!(Consent::load(&s, &f).unwrap().status, READY);
                for m in &seats {
                    assert!(!pool_bar(&s, &ID, &m.who))
                }
            }
            // A refused filing must not start or extend the period.
            assert_eq!(read(&s, &watch).unwrap(), expiry);
            charge_from(&mut s, &p, FILER, proof.clone(), t, codes::OK);
            if source != wire::WAKE && v >= 20 {
                let end = t + 30 * DAY;
                expiry = Some(end.to_be_bytes().to_vec());
                assert_eq!(audit_limits(&s, &ID, end - 1, 100, 51).unwrap(), (200, 25));
                assert_eq!(audit_limits(&s, &ID, end, 100, 51).unwrap(), (100, 51));
            }
            assert_eq!(read(&s, &watch).unwrap(), expiry);
            assert_eq!(read(&s, &KeyBuilder::new(WATCH).b32(&[9; 32]).build()).unwrap(), None);
            assert_eq!(Consent::load(&s, &f).unwrap().status, DONE);
            assert_eq!(read(&s, &outcome(&f, source)).unwrap().unwrap()[0], verdict);
            charge_from(&mut s, &p, FILER, proof, t + 1, codes::ALREADY_EXISTS);
            assert_eq!(read(&s, &watch).unwrap(), expiry);
            assert!(!pool_bar(&s, &ID, &RUNNER));
            match source {
                wire::WAKE => {
                    prior = seats[0].who;
                    assert!(!pool_bar(&s, &ID, &prior))
                }
                wire::RECHECK => {
                    assert!(pool_bar(&s, &ID, &prior));
                    assert!(seats.iter().all(|m| m.who != prior && !pool_bar(&s, &ID, &m.who)))
                }
                wire::PLANT => {
                    assert_ne!(prior, seats[0].who);
                    assert!(pool_bar(&s, &ID, &seats[0].who))
                }
                _ => unreachable!(),
            }
        }
    }
}

#[test]
fn paid_pages_cover_more_than_sixty_four_holders_and_full_committee() {
    let (p, mut s, d, q) = fixture_with_committee(19, 65, true);
    for i in 20..85u8 {
        let key = keys::principal(&[i; 32]);
        let mut person = typed::get::<Principal, _>(&s, &key).unwrap();
        person.merged_from = (1..=8)
            .map(|suffix| {
                let mut prior = [i; 32];
                prior[30] = suffix;
                prior
            })
            .collect();
        typed::put(&mut s, &key, &person).unwrap();
    }
    seed_fee(&mut s, &p, &PAYER);
    let first = edit(&form(wire::REQUEST, wire::WAKE, d, ZERO32, q), 7, U(9 * MAX));
    let ticket = charge_from(&mut s, &p, PAYER, first, NOW, codes::OK);
    let page = form(wire::NEXT, wire::WAKE, d, ticket, vec![]);
    let f = wire::parse(&page).unwrap();
    for part in 1..=9u32 {
        if part > 1 {
            charge_from(&mut s, &p, PAYER, page.clone(), NOW, codes::OK);
        }
        let a = Consent::load(&s, &f).unwrap();
        let n = (part * 8).min(65);
        assert_eq!((a.count, a.scan, a.eligible, a.balance), (65, n, n, MAX * u128::from(9 - part)));
        assert_eq!(a.status, if part == 9 { READY } else { OPEN });
    }
    for i in 0..65u32 {
        let seat = Seat::decode(&read(&s, &row(&f, i)).unwrap().unwrap()).unwrap();
        assert_eq!(seat.who, [20 + i as u8; 32]);
    }
}

#[test]
fn conflicts_and_no_longer_enrolled_holders_never_enter_snapshot() {
    let (p, mut s, d, q) = fixture(19, 3);
    for who in [RUNNER, FOUNDER, RECIPIENT, [9; 32], [10; 32], [11; 32], [164; 32]] {
        volunteer(&mut s, &p, who)
    }
    let stale = [20; 32];
    let k = keys::runner_opt_in(&ID, &stale);
    records::write(&mut s, &k, vec![U(2), U((NOW / DAY).into()), U(1), U(0)]).unwrap();
    let ticket = [88; 32];
    let a = open(&mut s, &p, d, &q, wire::WAKE, ticket);
    let f = wire::parse(&form(wire::NEXT, wire::WAKE, d, ticket, vec![])).unwrap();
    assert_eq!((a.count, a.scan, a.eligible), (10, 10, 2));
    for i in 0..2u32 {
        let m = Seat::decode(&read(&s, &row(&f, i)).unwrap().unwrap()).unwrap();
        assert_eq!(m.who, [21 + i as u8; 32]);
    }
    let (_, seats) = report(&mut s, &p, d, &a, wire::WAKE, wire::APPROVE);
    assert!(matches!(seats[0].who[0], 21 | 22));
}

#[test]
fn namespace_three_commitment_cannot_be_relabelled_or_retargeted() {
    let (p, mut s, d, q) = fixture(19, 4);
    let before = s.roots();
    // Every settled term, posting address, leaf index and proof shape is binding.
    for i in [0, 35, 43, 45, 77, 93, 125, 129, 137, 169, 173] {
        let mut changed = q.clone();
        changed[i] ^= 1;
        let b = form(wire::REQUEST, wire::WAKE, d, ZERO32, changed);
        assert!(invoke(&mut s, &p, PAYER, NOW, wire::CODE, &b, &[9; 32]).is_err());
        assert_eq!(s.roots(), before);
    }
    let mut extra = q;
    extra.extend([1; 32]);
    let b = form(wire::REQUEST, wire::WAKE, d, ZERO32, extra);
    assert!(invoke(&mut s, &p, PAYER, NOW, wire::CODE, &b, &[9; 32]).is_err());
    assert_eq!(s.roots(), before);
}

#[test]
fn a_real_selected_review_signature_cannot_raise_a_one_basis_point_request() {
    let (p, mut s, d, q) = fixture(19, 4);
    for who in [PAYER, FILER] {
        seed_fee(&mut s, &p, &who);
    }
    let request = edit(&form(wire::REQUEST, wire::WAKE, d, ZERO32, q), 5, U(1));
    let ticket = charge_from(&mut s, &p, PAYER, request, NOW, codes::OK);
    let f = wire::parse(&form(wire::NEXT, wire::WAKE, d, ticket, vec![])).unwrap();
    let mut candidate = Consent::load(&s, &f).unwrap();
    assert_eq!(candidate.rate, 1);
    // Compute a valid selected reviewer's signature as if the payer had
    // authorized 100%. The actual permission remains at one basis point.
    candidate.rate = 10_000;
    let (proof, _) = report(&mut s, &p, d, &candidate, wire::WAKE, wire::REJECT);
    let stored = Consent::load(&s, &f).unwrap();
    assert!(draw(&s, &p.network_id, &[0x79; 32], &stored, &f).is_err());
    let a = |s: &State| money::balance(s, HolderKind::Address, &wallet(&PAYER).key_id(), &p.currency_asset).unwrap();
    let before = a(&s);
    charge_from(&mut s, &p, FILER, proof, now(&p), WRONG);
    assert_eq!(a(&s), before);
    let after = Consent::load(&s, &f).unwrap();
    assert_eq!((after.rate, after.balance, after.status), (1, stored.balance, READY));
    assert!(read(&s, &outcome(&f, wire::WAKE)).unwrap().is_none());
    assert!(!pool_bar(&s, &ID, &RUNNER));
}

#[test]
fn neither_a_damaged_payment_committee_nor_a_damaged_active_committee_can_authorize_a_review() {
    for revision in [1, 2] {
        let (p, mut s, d, q) = fixture_with_committee(19, 4, true);
        let k = KeyBuilder::new(0xe17b).u8(2).b32(&ID).u32(revision).u8(0).build();
        let mut raw = read(&s, &k).unwrap().unwrap();
        raw[165] ^= 1;
        write(&mut s, &k, &raw).unwrap();
        let request = form(wire::REQUEST, wire::WAKE, d, ZERO32, q);
        let before = s.roots();
        assert!(invoke(&mut s, &p, PAYER, NOW, wire::CODE, &request, &[9; 32]).is_err());
        assert_eq!(s.roots(), before);
    }
}

#[test]
fn prior_approval_wallet_remains_related_after_a_change_of_owner() {
    // The reviewer keeps their original identity and rotates their anchor.
    // Their former account becomes a second wallet of another volunteer.
    fn rotate(s: &mut State, prior: &Seat, related: &B32) {
        assert_ne!(prior.who, *related);
        let old = wallet(&prior.who).address();
        let new = wallet(&[212; 32]).address();
        let prev = keys::principal(&prior.who);
        let mut from = typed::get::<Principal, _>(s, &prev).unwrap();
        assert_eq!(from.anchor, old);
        from.anchor = new;
        typed::put(s, &prev, &from).unwrap();
        typed::put(
            s,
            &keys::address_binding(&new),
            &typed::AddressBinding { principal_id: prior.who, via: 1, ..Default::default() },
        )
        .unwrap();
        typed::put(s, &keys::bound_at(&prior.who, 0), &typed::BoundAt { address: new }).unwrap();
        let next = keys::principal(related);
        let mut to = typed::get::<Principal, _>(s, &next).unwrap();
        to.wallets = 2;
        typed::put(s, &next, &to).unwrap();
        typed::put(
            s,
            &keys::address_binding(&old),
            &typed::AddressBinding { principal_id: *related, via: 1, index: 1, ..Default::default() },
        )
        .unwrap();
        typed::put(s, &keys::bound_at(related, 1), &typed::BoundAt { address: old }).unwrap();
        assert_eq!(network::owner(s, &prior.wallet).unwrap(), *related);
    }
    for before_draw in [true, false] {
        let (p, mut s, d, q) = fixture(19, 6);
        let a = open(&mut s, &p, d, &q, wire::WAKE, [30; 32]);
        let (approve, initial) = report(&mut s, &p, d, &a, wire::WAKE, wire::APPROVE);
        let time = now(&p);
        invoke(&mut s, &p, FILER, time, wire::CODE, &approve, &[75; 32]).unwrap();
        let prior = &initial[0];
        let related = (20..26u8).map(|n| [n; 32]).find(|who| *who != prior.who).unwrap();
        if before_draw {
            rotate(&mut s, prior, &related);
        }
        let check = form(wire::REQUEST, wire::RECHECK, d, ZERO32, q);
        invoke(&mut s, &p, PAYER, time, wire::CODE, &check, &[55; 32]).unwrap();
        let f = wire::parse(&form(wire::NEXT, wire::RECHECK, d, [55; 32], vec![])).unwrap();
        let a = Consent::load(&s, &f).unwrap();
        assert_eq!(a.eligible, if before_draw { 4 } else { 5 });
        let (negative, chosen) = report(&mut s, &p, d, &a, wire::RECHECK, wire::REJECT);
        let time = time + (time - NOW);
        if before_draw {
            assert!(chosen.iter().all(|seat| seat.who != related));
            invoke(&mut s, &p, FILER, time, wire::CODE, &negative, &[76; 32]).unwrap();
            assert!(pool_bar(&s, &ID, &prior.who));
        } else {
            rotate(&mut s, prior, &chosen[0].who);
            let before = s.roots();
            assert!(invoke(&mut s, &p, FILER, time, wire::CODE, &negative, &[76; 32]).is_err());
            assert_eq!(s.roots(), before);
            assert!(!pool_bar(&s, &ID, &prior.who));
        }
    }
}

#[test]
fn each_review_type_accepts_a_full_inclusion_path_and_only_its_own_paid_pages() {
    const BUYER: B32 = [99; 32];
    for version in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let (p, mut s, d, q) = fixture_path(version, 17, true, wire::MAX_PATH);
        assert_eq!(q.len(), 174 + 32 * wire::MAX_PATH as usize);
        actor(&mut s, BUYER);
        for who in [PAYER, BUYER, FILER] {
            seed_fee(&mut s, &p, &who)
        }
        let mut t = NOW;
        for (source, verdict) in
            [(wire::WAKE, wire::APPROVE), (wire::RECHECK, wire::REJECT), (wire::PLANT, wire::REJECT)]
        {
            let mut bad = q.clone();
            *bad.last_mut().unwrap() ^= 1;
            charge_from(&mut s, &p, PAYER, form(wire::REQUEST, source, d, ZERO32, bad), t, WRONG);
            let request = form(wire::REQUEST, source, d, ZERO32, q.clone());
            let initial = charge_from(&mut s, &p, PAYER, request.clone(), t, codes::OK);
            let page = form(wire::NEXT, source, d, initial, vec![]);
            let f = wire::parse(&page).unwrap();
            let mut a = Consent::load(&s, &f).unwrap();
            assert_eq!((a.status, a.count, a.scan), (OPEN, 17, 8));
            let stop = form(wire::REVOKE, source, d, initial, vec![]);
            charge_from(&mut s, &p, PAYER, stop, t, codes::OK);
            charge_from(&mut s, &p, PAYER, page, t, codes::ALREADY_EXISTS);
            let balance = |s: &State| {
                money::balance(s, HolderKind::Address, &wallet(&PAYER).key_id(), &p.currency_asset).unwrap()
            };
            let own = balance(&s);
            let ticket = charge_from(&mut s, &p, BUYER, request, t, codes::OK);
            let next = form(wire::NEXT, source, d, ticket, vec![]);
            let g = wire::parse(&next).unwrap();
            a = Consent::load(&s, &g).unwrap();
            assert_eq!((a.status, a.scan, a.balance), (OPEN, 16, 3 * MAX));
            charge_from(&mut s, &p, BUYER, next, t, codes::OK);
            a = Consent::load(&s, &g).unwrap();
            assert_eq!((a.status, a.scan, a.balance), (READY, 17, 2 * MAX));
            let (proof, _) = report(&mut s, &p, d, &a, source, verdict);
            t += now(&p) - NOW;
            charge_from(&mut s, &p, FILER, proof, t, codes::OK);
            assert_eq!(balance(&s), own);
            assert_eq!(Consent::load(&s, &f).unwrap().status, REVOKED);
            assert_eq!(Consent::load(&s, &g).unwrap().status, DONE);
        }
    }
}

// A complete proof and the full two-committee conflict scan must fit the quoted
// admission bound. One unit less is inadmissible and cannot consume consent.
#[test]
fn maximum_path_is_admissible_at_the_quoted_work_but_not_one_unit_lower() {
    use chain_tx::{
        codes::Reject,
        work::{admission_bound_for_header, Stored},
    };
    for version in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let (p, mut s, d, q) = fixture_path(version, 16, true, wire::MAX_PATH);
        for who in [PAYER, FILER] {
            seed_fee(&mut s, &p, &who)
        }
        let charge = |s: &mut State, who: B32, b: Value, t: u64| {
            let block = at(t);
            let env = Env { block, params: &p, ..testkit::env() };
            let signer = wallet(&who);
            let nonce = crate::nonce::expected(s, &who, &signer.key_id(), 0).unwrap();
            let mut tx = signed(&p, &who, nonce, b, t);
            let (a, _) = tx::admit_signed_at(s, &tx.encode().unwrap(), &p.rules, &block, &Native).unwrap();
            let stored = Stored::most(&p.rules);
            let limit =
                admission_bound_for_header(&a.op, &tx.signatures, &p.rules, false, &stored, &tx.header).unwrap();
            assert!(limit <= p.rules.max_tx_work);
            let before = s.roots();
            tx.header.max_work = limit - 1;
            tx.signatures = vec![signer.entry(&tx.tx_id().unwrap())];
            let (a, signers) = tx::admit_signed_at(s, &tx.encode().unwrap(), &p.rules, &block, &Native).unwrap();
            let rates = FeeRules::v1();
            let fees = BlockFees {
                fee_rules: &rates,
                base_fees: rates.first_base_fees(),
                ru_so_far: 0,
                proposer: ([0xb0; 32], [0xb1; 32]),
            };
            let step = FeeStep::new(&fees, signers.fee_allowance, &p.rules);
            let denied = tx::execute_charged_in(s, &env, &live(), &a, &signers.cosigners, &[], &step).unwrap();
            assert!(
                matches!(&denied,TxOutcome::Inadmissible(e) if *e==Reject::header(codes::WORK_EXHAUSTED,14)),
                "{denied:?} at {limit}"
            );
            assert_eq!(before, s.roots());
            tx.header.max_work = limit;
            tx.signatures = vec![signer.entry(&tx.tx_id().unwrap())];
            charged(s, &p, t, &tx, codes::OK)
        };
        let mut t = NOW;
        for (source, verdict) in
            [(wire::WAKE, wire::APPROVE), (wire::RECHECK, wire::REJECT), (wire::PLANT, wire::APPROVE)]
        {
            let ticket = charge(&mut s, PAYER, form(wire::REQUEST, source, d, ZERO32, q.clone()), t);
            let page = form(wire::NEXT, source, d, ticket, vec![]);
            let f = wire::parse(&page).unwrap();
            charge(&mut s, PAYER, page, t);
            let a = Consent::load(&s, &f).unwrap();
            assert_eq!((a.status, a.scan), (READY, 16));
            let (proof, _) = report(&mut s, &p, d, &a, source, verdict);
            t += now(&p) - NOW;
            charge(&mut s, FILER, proof, t);
            assert_eq!(Consent::load(&s, &f).unwrap().status, DONE);
        }
    }
}
