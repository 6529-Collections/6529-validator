//! Opt in only after an existing payment has settled. The caller provides
//! the signed ACT state. No wake, settlement or committee is added here.
use super::*;
use crate::consensus::RosterLists;
use chain_tx::champion_lifecycle as lifecycle;
const WORKER: B32 = [205; 32];
const SPONSOR: B32 = [206; 32];
const REPORTER: B32 = [207; 32];
const POSTER: B32 = [208; 32];

struct Context<'a> {
    p: &'a Params,
    lists: &'a dyn RosterLists,
    at: Block,
    id: B32,
}
impl Context<'_> {
    fn step(&mut self, state: &mut State, who: B32, time: u64, op: u16, body: Value, expected: u16) -> B32 {
        let p = self.p;
        self.at.height += 1;
        self.at.time_ms = time;
        let signer = wallet(&who);
        let principal = if who == POSTER { ZERO32 } else { who };
        let nonce = crate::nonce::expected(state, &principal, &signer.key_id(), 0).unwrap();
        let mut tx = SignedTx {
            network_id: p.network_id,
            header: TxHeader {
                principal,
                nonce,
                not_before: time - 1,
                expires_at: time + MINUTE,
                max_work: p.rules.max_tx_work,
                ..header(p, &who)
            },
            op_type: op,
            op_version: 1,
            body,
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures.push(signer.entry(&id));
        let (a, signers) = tx::admit_signed_at(state, &tx.encode().unwrap(), &p.rules, &self.at, &Native).unwrap();
        let rates = FeeRules::v1();
        let fees = BlockFees {
            fee_rules: &rates,
            base_fees: rates.first_base_fees(),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, signers.fee_allowance, &p.rules);
        let env = Env { params: p, block: self.at, ..testkit::env() };
        let result = tx::execute_charged_in(state, &env, self.lists, &a, &signers.cosigners, &[], &step).unwrap();
        let TxOutcome::Executed(result) = result else { panic!("rejected test at {op:04x}") };
        assert_eq!(result.code, expected, "{op:04x}");
        if expected != codes::OK {
            assert_eq!(result.handler_bytes, 0);
        }
        let receipt = result.fee.unwrap();
        assert_eq!(receipt, step.terms().unwrap().charge(result.ru_used, expected).unwrap());
        let balance = |s: &State| money::balance(s, HolderKind::Address, &signer.key_id(), &p.currency_asset).unwrap();
        let old = balance(state);
        state.apply(&result.diff).unwrap();
        assert_eq!(old - balance(state), receipt.charge);
        assert_eq!(crate::nonce::expected(state, &principal, &signer.key_id(), 0).unwrap(), nonce + 1);
        id
    }

    fn act(&self, mode: u8, digest: B32, ticket: B32, payload: Vec<u8>) -> Value {
        let source = if mode == wire::JOIN { 0 } else { wire::WAKE };
        edit(&form(mode, source, digest, ticket, payload), 0, Value::b32(&self.id))
    }
}

/// Supply the same post-payment state, roles and day list that admitted PAY.
pub(crate) fn verify_paid(
    s: &mut State,
    p: &Params,
    at: Block,
    lists: &dyn RosterLists,
    id: B32,
    version: u32,
    act: &Act,
) {
    let mut cx = Context { p, lists, at, id };
    assert_eq!(act.auditor, ZERO32);
    let d = act.digest(&p.network_id, &p.currency_asset, &id, version);
    let settle = KeyBuilder::new(0xe155).b32(&id).u64(act.wake).u16(act.index).build();
    let wake = subject(WAKE, &id, &d);
    let snapshot = read(s, &wake).unwrap().unwrap();
    assert_eq!(read(s, &settle).unwrap(), Some(d.to_vec()));
    assert_eq!(snapshot, [&act.runner[..], &ZERO32, &act.kind.to_be_bytes(), &at.time_ms.to_be_bytes()].concat());
    assert!(!pool_bar(s, &id, &act.runner));
    for who in [POSTER, WORKER, SPONSOR, REPORTER] {
        let w = wallet(&who);
        assert!(money::bound_to(s, &w.address()).unwrap().is_none());
        if who != POSTER {
            assert!(!records::exists(s, &keys::principal(&who)).unwrap());
            actor(s, who);
            crate::champions::prove(s, &w.address()).unwrap();
        }
        money::credit(s, HolderKind::Address, &w.key_id(), &p.currency_asset, MAX * 10).unwrap();
    }
    let minute = at.time_ms / MINUTE;
    let posted = (minute + 1) * MINUTE;
    let leaf = wire::leaf(&p.network_id, &id, act.wake, &d, &act.leaf);
    let root = Abi::tagged("6529.AI.ChampionRoot.v1").uint(1).bytes32(&leaf).hash();
    let anchor =
        Struct(vec![U(3), U(minute.into()), U(2), U(65535), Value::b32(&root), U(1), U(0), U(0), Bytes(vec![])]);
    cx.step(s, POSTER, posted, chain_tx::champion_anchor::CODE, anchor, codes::OK);

    let key = wallet(&WORKER).key_id();
    let public = service(&WORKER).public_key();
    let provider = typed::Provider {
        status: chain_tx::ai_ops::status::ACTIVE,
        version: 1,
        offers: chain_tx::ai_ops::offer::VM,
        keys: vec![0],
        ..Default::default()
    };
    typed::put(s, &keys::provider(&key), &provider).unwrap();
    typed::put(
        s,
        &keys::serving_key(&key, 0),
        &typed::ServingKey { public_key: public, active_from: posted, retired_at: 0 },
    )
    .unwrap();
    typed::put(s, &keys::serving_key_owner(&public), &typed::ServingKeyOwner { provider: key, key_index: 0 }).unwrap();
    let opt = Struct(vec![Value::b32(&id), U(0), Value::Bool(true)]);
    cx.step(s, WORKER, posted, lifecycle::RUNNER, opt, codes::OK);
    let tomorrow = (posted / DAY + 1) * DAY;
    let join = cx.act(wire::JOIN, ZERO32, ZERO32, vec![0; 2]);
    cx.step(s, WORKER, tomorrow, wire::CODE, join, codes::OK);

    let q = [
        &p.currency_asset[..],
        &version.to_be_bytes(),
        &act.wake.to_be_bytes(),
        &act.index.to_be_bytes(),
        &act.recipient,
        &act.amount.to_be_bytes(),
        &act.leaf,
        &act.mandate.to_be_bytes(),
        &act.expires.to_be_bytes(),
        &wallet(&POSTER).key_id(),
        &0u32.to_be_bytes(),
    ]
    .concat();
    let begin = edit(&cx.act(wire::REQUEST, d, ZERO32, q), 8, U(u128::from(posted + KEEP)));
    let ticket = cx.step(s, SPONSOR, tomorrow, wire::CODE, begin, codes::OK);
    let form = wire::parse(&cx.act(wire::NEXT, d, ticket, vec![])).unwrap();
    let a = Consent::load(s, &form).unwrap();
    assert_eq!((a.status, a.eligible), (READY, 1));
    let t = tomorrow + 3 * u64::from(p.rules.slots_per_epoch) * u64::from(p.rules.slot_ms);
    let mix = [0xab; 32];
    assert!(randao::mix_of(s, a.epoch).unwrap().is_none());
    records::write(s, &keys::randao_mix(a.epoch), vec![Value::b32(&mix)]).unwrap();
    let (draw, seats) = draw(s, &p.network_id, &mix, &a, &form).unwrap();
    assert_eq!(seats[0].who, WORKER);
    let r = wire::Report { verdict: wire::REJECT, reasons: [0xde; 32], signatures: vec![] };
    let sig = service(&WORKER).sign(&r.message(&p.network_id, p.rules.version, &form, &draw, &WORKER, 0));
    let bytes = [&[wire::REJECT][..], &r.reasons, &sig].concat();
    let report = cx.act(wire::FILE, d, ticket, bytes);
    cx.step(s, REPORTER, t, wire::CODE, report.clone(), codes::OK);
    assert!(pool_bar(s, &id, &act.runner));
    assert_eq!(read(s, &settle).unwrap(), Some(d.to_vec()));
    assert_eq!(read(s, &wake).unwrap(), Some(snapshot));
    cx.step(s, REPORTER, t, wire::CODE, report, codes::ALREADY_EXISTS);
}

#[test]
fn signed_anchor_and_reviewer_path_after_a_verified_record() {
    let (p, mut s, _, _) = fixture(19, 0);
    seed_fee(&mut s, &p, &PAYER);
    let act = Act {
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
    crate::handlers::champion_governance::findings::verify_paid(&mut s, &p, at(WHEN), &live(), ID, 1, &act);
}
