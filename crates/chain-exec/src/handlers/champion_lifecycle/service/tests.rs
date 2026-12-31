//! Public record fixtures only. A positive inspection proves eligibility,
//! never an assignment, signed payment, or successful committee decision.
use super::*;
use crate::{
    handlers::testkit,
    params::{Block, Params},
    signer::Signer,
    typed::{AddressBinding, Champion},
};
use chain_state::{records, State};
use chain_tx::{champions::PRINCIPAL_CHAMPION, ids, rules::Rules, schema::Value, versions, TxHeader};

const ID: B32 = [0xa1; 32];
const FIRST: B32 = [0xb1; 32];
const SECOND: B32 = [0xc1; 32];
const DAY: u64 = 20_800;
const NOW: u64 = DAY * DAY_MS;

fn profile(version: u32) -> Params {
    let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=version {
        rules.version = n;
        rules.define(versions::definition(n).unwrap());
        if let Some(values) = versions::entry_params(n) {
            rules.apply_params(&values).unwrap();
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        rules.currency_asset = ids::asset_6529();
        rules.issuance_start_day = 20_810;
        rules.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    }
    Params::new(rules)
}

fn at(p: &Params, time_ms: u64) -> Env<'_> {
    Env { params: p, block: Block { height: 500, time_ms }, ..testkit::env() }
}

fn context<T>(p: &Params, who: B32, time_ms: u64, f: impl FnOnce(&Cx<'_>) -> T) -> T {
    let address = [who[0]; 20];
    let h = TxHeader {
        rule_version: p.rules.version,
        principal: who,
        key_type: 1,
        key_id: address_word(&address),
        fee_mode: 3,
        expires_at: time_ms + 1000,
        ..Default::default()
    };
    let signer = Signer::Wallet { address };
    let block = Block { height: 500, time_ms };
    let mut cx = testkit::cx(&h, &signer, p);
    cx.block = &block;
    f(&cx)
}

fn role(s: &mut State, p: &Params, who: B32, now: u64, op: u16, version: u128, on: bool) {
    let body = Value::Struct(vec![Value::b32(&ID), Value::Uint(version), Value::Bool(on)]);
    context(p, who, now, |cx| super::super::run(s, cx, op, &body)).unwrap();
}

fn account(who: B32) -> B32 {
    address_word(&[who[0]; 20])
}

fn active(s: &mut State, who: B32, public_key: B32) {
    let provider = account(who);
    let key = ServingKey { public_key, active_from: NOW - 10, retired_at: 0 };
    typed::put(s, &keys::serving_key(&provider, 0), &key).unwrap();
    let owner = ServingKeyOwner { provider, key_index: 0 };
    typed::put(s, &keys::serving_key_owner(&key.public_key), &owner).unwrap();
}

fn setup(p: &Params, second_role: u16) -> State {
    let mut s = State::new();
    let champion = Champion { founder: [9; 32], ..Default::default() };
    typed::put(&mut s, &keys::champion(&ID), &champion).unwrap();
    for who in [ID, FIRST, SECOND] {
        let anchor = [who[0]; 20];
        let principal = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            flags: if who == ID { PRINCIPAL_CHAMPION } else { 0 },
            anchor,
            ..Default::default()
        };
        typed::put(&mut s, &keys::principal(&who), &principal).unwrap();
        let binding = AddressBinding { principal_id: who, via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&anchor), &binding).unwrap();
        if who != ID {
            let provider = Provider {
                status: ai_ops::status::ACTIVE,
                version: 1,
                offers: ai_ops::offer::VM,
                keys: vec![0],
                ..Default::default()
            };
            typed::put(&mut s, &keys::provider(&account(who)), &provider).unwrap();
            active(&mut s, who, [who[0] + 1; 32]);
            let op = if who == FIRST { ch::RUNNER } else { second_role };
            role(&mut s, p, who, NOW - 1, op, 0, true);
        }
    }
    s
}

fn payment() -> ch::Act {
    ch::Act {
        wake: DAY,
        mandate: 0,
        index: 2,
        kind: 1,
        recipient: [4; 32],
        amount: 7,
        leaf: [3; 32],
        runner: FIRST,
        auditor: SECOND,
        expires: NOW + 1000,
    }
}

fn refuse<T>(result: Result<T, Fail>, code: u16) {
    assert!(matches!(result, Err(Fail::Rule(e)) if e.code == code));
}

#[test]
fn joint_registrations_activate_together_on_the_day_boundary() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let s = setup(&p, ch::RUNNER);
        assert!(!enrolled(&s, &ID, &FIRST, ch::RUNNER, DAY - 1).unwrap());
        let pair = inspect(&s, &at(&p, NOW), &ID, &payment(), 0, 0).unwrap();
        assert_eq!(pair.runner.account, account(FIRST));
        assert_eq!(pair.auditor.account, account(SECOND));
        recheck(&s, &at(&p, NOW + 20), &ID, &payment(), &pair).unwrap();
    }
}

#[test]
fn watcher_or_executor_is_not_an_auditor() {
    let p = profile(19);
    for op in [ch::WATCHER, ch::EXECUTOR] {
        let s = setup(&p, op);
        assert!(enrolled(&s, &ID, &SECOND, op, DAY).unwrap());
        refuse(inspect(&s, &at(&p, NOW), &ID, &payment(), 0, 0), 0x3111);
    }
}

#[test]
fn day_edits_preserve_current_permission_until_the_next_day() {
    let p = profile(19);
    let mut s = setup(&p, ch::RUNNER);
    let pair = inspect(&s, &at(&p, NOW), &ID, &payment(), 0, 0).unwrap();
    role(&mut s, &p, SECOND, NOW + 1, ch::RUNNER, 1, false);
    role(&mut s, &p, SECOND, NOW + 2, ch::RUNNER, 2, true);
    role(&mut s, &p, SECOND, NOW + 3, ch::RUNNER, 3, false);
    recheck(&s, &at(&p, NOW + 3), &ID, &payment(), &pair).unwrap();
    assert!(!enrolled(&s, &ID, &SECOND, ch::RUNNER, DAY + 1).unwrap());
    let act = ch::Act { wake: DAY + 1, expires: NOW + DAY_MS + 100, ..payment() };
    refuse(inspect(&s, &at(&p, NOW + DAY_MS), &ID, &act, 0, 0), 0x3111);
}

#[test]
fn malformed_intervals_stop_instead_of_silently_dropping_a_verdict() {
    let p = profile(19);
    let mut s = setup(&p, ch::RUNNER);
    for row in [[1, 0, 0, 1], [0, DAY, 1, 0], [1, DAY + 2, 0, 1]] {
        let values = row.into_iter().map(|v| Value::Uint(v.into())).collect();
        records::write(&mut s, &keys::runner_opt_in(&ID, &SECOND), values).unwrap();
        assert!(matches!(inspect(&s, &at(&p, NOW), &ID, &payment(), 0, 0), Err(Fail::Stop(_))));
    }
}

#[test]
fn agreement_cannot_survive_an_identity_merge_or_wallet_rebinding() {
    let p = profile(19);
    let s = setup(&p, ch::RUNNER);
    let env = at(&p, NOW + 10);
    let pair = inspect(&s, &env, &ID, &payment(), 0, 0).unwrap();
    for who in [FIRST, SECOND] {
        let mut merged = s.fork();
        let mut owner = typed::get::<Principal, _>(&s, &keys::principal(&who)).unwrap();
        owner.status = Principal::MERGED;
        owner.merged_into = ID;
        typed::put(&mut merged, &keys::principal(&who), &owner).unwrap();
        refuse(recheck(&merged, &env, &ID, &payment(), &pair), 0x311c);
        let mut rebound = s.fork();
        let binding = AddressBinding { principal_id: ID, via: 1, ..Default::default() };
        typed::put(&mut rebound, &keys::address_binding(&owner.anchor), &binding).unwrap();
        refuse(recheck(&rebound, &env, &ID, &payment(), &pair), 0x311c);
    }
}

#[test]
fn bond_status_minimum_and_suspension_rechecked_at_delivery() {
    use ai_payments::{put_bond, Bond};
    let p = profile(19);
    let mut s = setup(&p, ch::RUNNER);
    let pair = inspect(&s, &at(&p, NOW), &ID, &payment(), 0, 0).unwrap();
    let env = at(&p, NOW + 10);
    let a = account(SECOND);
    for bond in [
        Bond { status: 2, ..Default::default() },
        Bond { bond: 1, bond_required: 2, ..Default::default() },
        Bond { suspended_until: NOW + 11, ..Default::default() },
    ] {
        put_bond(&mut s, &a, &p.currency_asset, &bond).unwrap();
        refuse(recheck(&s, &env, &ID, &payment(), &pair), 0x311c);
    }
    let restored = Bond { status: 1, bond: 2, bond_required: 2, suspended_until: NOW + 10, ..Default::default() };
    put_bond(&mut s, &a, &p.currency_asset, &restored).unwrap();
    recheck(&s, &env, &ID, &payment(), &pair).unwrap();
}

#[test]
fn key_replacement_cannot_inherit_a_previous_verdict() {
    let p = profile(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
    let mut s = setup(&p, ch::RUNNER);
    let env = at(&p, NOW);
    let pair = inspect(&s, &env, &ID, &payment(), 0, 0).unwrap();
    active(&mut s, SECOND, [5; 32]);
    assert!(inspect(&s, &env, &ID, &payment(), 0, 0).is_ok());
    refuse(recheck(&s, &env, &ID, &payment(), &pair), 0x3112);
}

#[test]
fn grant_index_and_key_lifetime_must_still_match_at_delivery() {
    let p = profile(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
    let s = setup(&p, ch::RUNNER);
    let env = at(&p, NOW);
    let pair = inspect(&s, &env, &ID, &payment(), 0, 0).unwrap();
    let k = keys::serving_key(&account(FIRST), 0);
    let key = typed::get::<ServingKey, _>(&s, &k).unwrap();
    for (from, retired) in [(NOW + 1, 0), (NOW - 1, NOW)] {
        let mut changed = s.fork();
        let update = ServingKey { public_key: key.public_key, active_from: from, retired_at: retired };
        typed::put(&mut changed, &k, &update).unwrap();
        refuse(recheck(&changed, &env, &ID, &payment(), &pair), 0x3112);
    }
    let mut changed = s.fork();
    let other = ServingKeyOwner { provider: account(FIRST), key_index: 1 };
    typed::put(&mut changed, &keys::serving_key_owner(&key.public_key), &other).unwrap();
    refuse(recheck(&changed, &env, &ID, &payment(), &pair), 0x3112);
    refuse(inspect(&s, &env, &ID, &payment(), 1, 0), 0x311c);
}

#[test]
fn paused_provider_or_lost_vm_offer_closes_both_positions() {
    let p = profile(19);
    let s = setup(&p, ch::RUNNER);
    let env = at(&p, NOW);
    let pair = inspect(&s, &env, &ID, &payment(), 0, 0).unwrap();
    for who in [FIRST, SECOND] {
        let k = keys::provider(&account(who));
        for (status, offers) in [(2, ai_ops::offer::VM), (1, 0)] {
            let mut changed = s.fork();
            let mut rec = typed::get::<Provider, _>(&s, &k).unwrap();
            rec.status = status;
            rec.offers = offers;
            typed::put(&mut changed, &k, &rec).unwrap();
            refuse(recheck(&changed, &env, &ID, &payment(), &pair), 0x311c);
        }
    }
}

#[test]
fn malformed_review_bar_stops_and_valid_bar_disqualifies() {
    let p = profile(19);
    let mut s = setup(&p, ch::RUNNER);
    let env = at(&p, NOW);
    let pair = inspect(&s, &env, &ID, &payment(), 0, 0).unwrap();
    let k = keys::KeyBuilder::new(0xe167).b32(&FIRST).build();
    s.set(&k, vec![0xe1, 0x67, 0, 1]).unwrap();
    assert!(matches!(recheck(&s, &env, &ID, &payment(), &pair), Err(Fail::Stop(_))));
    s.set(&k, [&[0xe1, 0x67, 0, 1][..], &[9; 32]].concat()).unwrap();
    refuse(recheck(&s, &env, &ID, &payment(), &pair), 0x311c);
}

#[test]
fn reject_controls_that_expire_or_pay_a_service_provider() {
    let p = profile(19);
    let s = setup(&p, ch::RUNNER);
    let env = at(&p, NOW);
    let check = |a| inspect(&s, &env, &ID, &a, 0, 0);
    refuse(check(ch::Act { wake: DAY - 1, ..payment() }), 0x3120);
    refuse(check(ch::Act { expires: NOW, ..payment() }), 0x3120);
    refuse(check(ch::Act { auditor: FIRST, ..payment() }), 0x310a);
    refuse(check(ch::Act { runner: ID, ..payment() }), 0x310a);
    for recipient in [FIRST, SECOND] {
        refuse(check(ch::Act { recipient, ..payment() }), 0x3122);
    }
    refuse(inspect(&s, &at(&profile(18), NOW), &ID, &payment(), 0, 0), codes::UNKNOWN_VERSION);
}

#[test]
fn no_signature_or_different_action_never_completes_a_review() {
    let p = profile(19);
    let s = setup(&p, ch::RUNNER);
    let proof = ch::Proof { act: payment(), runner_key: 0, auditor_key: 0, runner_sig: [0; 64], auditor_sig: [0; 64] };
    context(&p, ID, NOW, |cx| {
        let check = |a| review(&s, cx, &ID, 1, &a, &proof);
        refuse(check(payment()), 0x3112);
        refuse(check(ch::Act { amount: 8, ..payment() }), 0x3112);
        refuse(check(ch::Act { recipient: FIRST, ..payment() }), 0x3112);
        refuse(review(&s, cx, &ID, 0, &payment(), &proof), 0x3112);
    });
}

#[test]
fn trusted_runner_has_no_reviewer_reads_or_writes_and_keeps_all_permissions() {
    use chain_state::{state::Recorder, Overlay};
    use chain_tx::testing::SessionKey;
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let mut state = setup(&p, ch::RUNNER);
        let key = SessionKey::from_seed(b"synthetic runner");
        active(&mut state, FIRST, key.public_key());
        let act = ch::Act { auditor: ZERO32, ..payment() };
        let digest = act.digest(&p.network_id, &p.currency_asset, &ID, 1);
        let mut proof = ch::Proof {
            act: act.clone(),
            runner_key: 0,
            auditor_key: 0,
            runner_sig: key.sign(&digest),
            auditor_sig: [0; 64],
        };
        let before = state.roots();
        let trace = Recorder::new(&state);
        let ov = Overlay::new(&trace);
        let pair = context(&p, ID, NOW, |cx| review(&ov, cx, &ID, 1, &act, &proof)).unwrap();
        assert_eq!(pair.auditor, ABSENT);
        recheck(&ov, &at(&p, NOW), &ID, &act, &pair).unwrap();
        assert!(ov.into_diff().is_empty());
        let reads = trace.keys();
        let runner = account(FIRST);
        let reviewer = account(SECOND);
        assert!(reads.contains(&keys::provider(&runner)));
        assert!(!reads.contains(&keys::provider(&reviewer)));
        assert!(!reads.contains(&keys::principal(&SECOND)));
        assert!(!reads.contains(&keys::principal(&ZERO32)));
        assert!(!reads.contains(&keys::serving_key(&reviewer, 0)));
        assert!(!reads.contains(&keys::runner_opt_in(&ID, &SECOND)));
        assert!(!reads.iter().any(|k| matches!(&k[..2], [0x14, 0x16] | [0xe1, 0x6e] | [0xe1, 0x6f] | [0xe1, 0x69])));
        assert_eq!(state.roots(), before);
        let mut data = vec![];
        pair.append(&mut data);
        assert_eq!(data.len(), Pair::WIDTH);
        assert_eq!(Pair::parse(&data).unwrap(), pair);
        for index in 66..132 {
            data[index] = 1;
            assert!(Pair::parse(&data).is_err());
            data[index] = 0;
        }
        let rejected = |proof: &ch::Proof| context(&p, ID, NOW, |cx| review(&state, cx, &ID, 1, &act, proof));
        proof.auditor_key = 1;
        refuse(rejected(&proof), 0x3112);
        proof.auditor_key = 0;
        proof.auditor_sig[0] = 1;
        refuse(rejected(&proof), 0x3112);
        proof.auditor_sig = [0; 64];
        proof.runner_sig[10] ^= 1;
        refuse(rejected(&proof), 0x3112);
        active(&mut state, FIRST, [0xab; 32]);
        refuse(recheck(&state, &at(&p, NOW), &ID, &act, &pair), 0x3112);
    }
}

#[test]
fn voting_authority_may_outlive_a_valid_opening_but_direct_payment_cannot() {
    let p = profile(19);
    let mut state = setup(&p, ch::RUNNER);
    let key = chain_tx::testing::SessionKey::from_seed(b"synthetic opening");
    active(&mut state, FIRST, key.public_key());
    let expires = NOW + DAY_MS + 60_000;
    let act = ch::Act { auditor: ZERO32, expires, ..payment() };
    let digest = act.digest(&p.network_id, &p.currency_asset, &ID, 1);
    let proof = ch::Proof {
        act: act.clone(),
        runner_key: 0,
        auditor_key: 0,
        runner_sig: key.sign(&digest),
        auditor_sig: [0; 64],
    };
    context(&p, ID, NOW, |cx| {
        refuse(review(&state, cx, &ID, 1, &act, &proof), 0x3120);
        let check = |c: &Cx<'_>, t| review_opening(&state, c, &ID, 1, &act, &proof, t);
        assert!(check(cx, expires).is_ok());
        refuse(check(cx, NOW), 0x3120);
        refuse(check(cx, expires + 1), 0x3120);
        let mut changed = cx.header.clone();
        changed.expires_at = NOW;
        refuse(check(&Cx { header: &changed, ..*cx }, expires), 0x3120);
        changed.expires_at = NOW + 1000;
        changed.not_before = NOW + 1;
        refuse(check(&Cx { header: &changed, ..*cx }, expires), 0x3120);
    });
}

#[test]
fn a_prior_finding_never_enables_the_legacy_auditor_or_a_mandatory_retest() {
    use chain_state::{
        keys::KeyBuilder,
        state::{Recorder, StateWrite},
        Overlay,
    };
    use chain_tx::testing::SessionKey;
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let mut s = setup(&p, ch::RUNNER);
        let sk = SessionKey::from_seed(b"ordinary trusted runner");
        active(&mut s, FIRST, sk.public_key());
        let act = ch::Act { auditor: ZERO32, ..payment() };
        let proof = ch::Proof {
            act: act.clone(),
            runner_key: 0,
            auditor_key: 0,
            runner_sig: sk.sign(&act.digest(&p.network_id, &p.currency_asset, &ID, 1)),
            auditor_sig: [0; 64],
        };
        let observed = |s: &State| {
            let before = s.roots();
            let trace = Recorder::new(s);
            let ov = Overlay::new(&trace);
            let pair = context(&p, ID, NOW, |cx| review(&ov, cx, &ID, 1, &act, &proof)).unwrap();
            assert_eq!(pair.auditor, ABSENT);
            recheck(&ov, &at(&p, NOW), &ID, &act, &pair).unwrap();
            assert!(ov.into_diff().is_empty());
            assert_eq!(before, s.roots());
            let read = trace.keys();
            assert!(read.contains(&keys::provider(&account(FIRST))));
            assert!(!read.contains(&keys::provider(&account(SECOND))));
            assert!(!read.iter().any(|k| matches!(
                keys::family_of(k),
                Some(0xe140..=0xe14c | 0xe169 | 0xe16a | 0xe16e | 0xe16f | 0x1416 | 0x1205)
            )));
            read
        };
        let actual = observed(&s);
        let watch = KeyBuilder::new(0xe169).b32(&ID).build();
        let ended_pause = KeyBuilder::new(0xe168).b32(&ID).u16(act.kind).build();
        // Repeated observation intervals and the end of a prior pause
        // were historically used as proposed mandatory-audit triggers.
        for days in [1, 30] {
            for (k, t) in [(&watch, NOW + days * DAY_MS), (&ended_pause, NOW - 1)] {
                let bytes = [&k[..2], &1u16.to_be_bytes(), &t.to_be_bytes()].concat();
                s.set(k, bytes).unwrap();
            }
            assert_eq!(actual, observed(&s));
        }
    }
}

#[test]
fn a_signed_trial_commitment_cannot_open_an_audit_on_either_live_profile() {
    use chain_state::state::Recorder;
    use chain_tx::{ai_audit, envelope::SignedTx, sig::Native, testing::Wallet};
    let signer = Wallet::from_seed(b"preview commitment");
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let mut cid = vec![1, 0x55, 0x12, 32];
        cid.extend([9; 32]);
        let mut tx = SignedTx {
            network_id: p.network_id,
            header: TxHeader {
                rule_version: version,
                principal: FIRST,
                key_type: 1,
                key_id: signer.key_id(),
                nonce: 0,
                not_before: NOW - 1,
                expires_at: NOW + 1_000,
                fee_mode: 3,
                max_fee: 20_000_000_000_000_000_000,
                max_work: p.rules.max_tx_work,
                ..Default::default()
            },
            op_type: ai_audit::REGISTER,
            op_version: 1,
            body: Value::Struct(vec![Value::b32(&[17; 32]), Value::Uint(2), Value::b32(&[13; 32]), Value::Bytes(cid)]),
            signatures: vec![],
        };
        tx.signatures.push(signer.entry(&tx.tx_id().unwrap()));
        let bytes = tx.encode().unwrap();
        assert!(!p.rules.accepts_op(ai_audit::REGISTER, 1));
        let error = SignedTx::decode_admitted(&bytes, &p.rules).unwrap_err();
        assert!(matches!(error.code, codes::UNKNOWN_VERSION | codes::UNKNOWN_OP));
        let s = setup(&p, ch::RUNNER);
        let trace = Recorder::new(&s);
        let root = s.roots();
        let checked = crate::tx::admit_signed_at(&trace, &bytes, &p.rules, &at(&p, NOW).block, &Native);
        assert!(matches!(checked,Err(Fail::Rule(e)) if e.code==error.code));
        assert!(trace.keys().is_empty());
        assert_eq!(root, s.roots());
    }
}
