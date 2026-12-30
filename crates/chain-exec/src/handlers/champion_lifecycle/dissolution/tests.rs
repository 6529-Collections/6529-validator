//! Existing operation shape in a private selector overlay. All facts, balances
//! and actors are synthetic. Only charged uses in-memory test wallets.
mod charged;

use super::*;
use crate::{
    handlers::{
        self,
        testkit::{self, code_of, cx, BLOCK},
    },
    meter::{Meter, Metered},
    params::{Block, Params},
};
use chain_state::{state::Recorder, Entries, Overlay, State, StateError, StateView};
use chain_tx::{header::TxHeader, ids, ops::Op, rules::Rules};
use Value::{Struct, Uint};

const ID: B32 = [1; 32];
const FOUNDER: B32 = [2; 32];
const HUMAN: B32 = [7; 32];
const ADDRESS: [u8; 20] = [7; 20];
const TARGET: B32 = [6; 32];
const DUE: u64 = BLOCK.time_ms + 10;

fn params(version: u32) -> Params {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(e) = chain_tx::versions::entry_params(v) {
            r.apply_params(&e).unwrap();
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20_810;
    }
    if version == 18 {
        assert!(r.runs(0x1010, 1));
        assert!(!r.joint_19() && !r.runs(ch::DISSOLVE, 1) && !r.accepts_op(ch::DISSOLVE, 1));
        return Params::new(r);
    }
    assert!(r.joint_19() && ch::registration(&r));
    assert!(r.runs(ch::DISSOLVE, 1) && r.accepts_op(ch::DISSOLVE, 1));
    assert!(!r.runs(ch::DISSOLVE, 2) && !r.accepts_op(ch::DISSOLVE, 2));
    Params::new(r)
}
fn actor(s: &mut State, id: B32, address: [u8; 20], flags: u8) {
    let a = Principal {
        status: Principal::ACTIVE,
        kind: Principal::PERSON,
        flags,
        anchor: address,
        wallets: 1,
        ..Default::default()
    };
    typed::put(s, &keys::principal(&id), &a).unwrap();
    typed::put(
        s,
        &keys::address_binding(&address),
        &typed::AddressBinding { principal_id: id, via: 1, ..Default::default() },
    )
    .unwrap();
    typed::put(s, &keys::bound_at(&id, 0), &typed::BoundAt { address }).unwrap();
}
fn initial() -> Charter {
    Charter {
        document: [3; 32],
        constitution: [4; 32],
        kind: 4,
        mutable: true,
        post_limit: 10,
        per_act: 10,
        per_day: 20,
        recipient: [5; 32],
        dissolve_at: DUE,
        destination: TARGET,
        elector: HUMAN,
    }
}
fn history(v: u32) -> Vec<u8> {
    key(HISTORY, &ID, &v.to_be_bytes())
}
fn reveal(s: &mut State, v: u32, rules: Charter, original: B32, protected: u32) {
    let hash = rules.commitment();
    let mut life = Life { version: v, ..Default::default() };
    life.rules = rules;
    let payload = life.bytes();
    save(s, &history(v), &payload).unwrap();
    save(s, &key(LIFE, &ID, &[]), &payload).unwrap();
    let mut head = protected.to_be_bytes().to_vec();
    head.extend(v.to_be_bytes());
    head.extend(hash);
    head.extend(original);
    save(s, &key(HEAD, &ID, &[]), &head).unwrap();
    typed::put(
        s,
        &keys::champion(&ID),
        &Champion { founder: FOUNDER, charter_hash: hash, daily_out_cap: 30, ..Default::default() },
    )
    .unwrap();
}
fn state() -> State {
    with_charter(State::new())
}
fn with_charter(mut s: State) -> State {
    actor(&mut s, HUMAN, ADDRESS, 0);
    actor(&mut s, ID, [1; 20], chain_tx::champions::PRINCIPAL_CHAMPION);
    actor(&mut s, FOUNDER, [2; 20], chain_tx::champions::PRINCIPAL_FOUNDER);
    let charter = initial();
    let original = charter.commitment();
    let mut consent = FOUNDER.to_vec();
    consent.extend(original);
    consent.extend(30u128.to_be_bytes());
    save(&mut s, &key(ORIGIN, &ID, &[]), &consent).unwrap();
    reveal(&mut s, 1, charter, original, 1);
    s
}
fn header(p: &Params) -> TxHeader {
    TxHeader {
        rule_version: p.rules.version,
        key_type: 1,
        fee_mode: 3,
        principal: HUMAN,
        key_id: address_word(&ADDRESS),
        ..Default::default()
    }
}
fn operation(version: u32) -> Op {
    Op::from_value(ch::DISSOLVE, &Struct(vec![Value::b32(&ID), Uint(version.into())])).unwrap()
}
fn execute(s: &mut dyn StateWrite, p: &Params, version: u32, at: u64) -> Result<(), Fail> {
    let h = header(p);
    let w = Signer::Wallet { address: ADDRESS };
    let block = Block { time_ms: at, ..BLOCK };
    handlers::run(s, &Cx { block: &block, ..cx(&h, &w, p) }, &operation(version))
}
fn unchanged(s: &State, p: &Params, v: u32, at: u64, expected: u16) {
    let roots = s.roots();
    let mut overlay = Overlay::new(s);
    assert_eq!(code_of(execute(&mut overlay, p, v, at)), expected);
    assert!(overlay.diff().is_empty());
    assert_eq!(s.roots(), roots);
}
fn writes(v: u32) -> [Vec<u8>; 5] {
    [keys::champion(&ID), history(v + 1), key(LIFE, &ID, &[]), key(HEAD, &ID, &[]), key(NOTICE, &ID, &[])]
}
#[test]
fn public_condition_has_a_precise_boundary_and_an_immutable_pending_destination() {
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        for at in [DUE, DUE + 1] {
            let mut s = state();
            let before = current(&s, &ID).unwrap();
            unchanged(&s, &p, 1, DUE - 1, 0x3105);
            unchanged(&s, &p, 0, DUE, codes::STALE_VERSION);
            let mut o = Overlay::new(&s);
            execute(&mut o, &p, 1, at).unwrap();
            let diff = o.into_diff();
            assert_eq!(diff.len(), 5);
            for k in writes(1) {
                assert!(matches!(diff.get(&k), Some(Some(_))));
            }
            s.apply(&diff).unwrap();
            let after = current(&s, &ID).unwrap();
            assert!(after.dissolved);
            assert_eq!(after.version, 2);
            assert_eq!(before.rules, after.rules);
            assert_eq!(read(&s, &history(1)).unwrap().unwrap(), before.bytes());
            assert_eq!(read(&s, &history(2)).unwrap().unwrap(), after.bytes());
            let rec = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
            assert_eq!((rec.paused, rec.founder, rec.charter_hash), (1, FOUNDER, before.charter));
            let receipt = read(&s, &key(NOTICE, &ID, &[])).unwrap().unwrap();
            assert_eq!(receipt.len(), 124);
            assert_eq!(&receipt[..4], &1u32.to_be_bytes());
            assert_eq!(receipt[4..36], before.charter);
            assert_eq!(receipt[36..68], TARGET);
            assert_eq!(receipt[68..76], DUE.to_be_bytes());
            assert_eq!(receipt[76..84], at.to_be_bytes());
            assert_eq!(receipt[84..92], BLOCK.height.to_be_bytes());
            assert_eq!(receipt[92..], testkit::TX_ID);
            unchanged(&s, &p, 2, DUE + 2, codes::TARGET_INACTIVE);
        }
    }
}

#[test]
fn current_charter_cannot_stand_in_for_creation_or_change_a_locked_field() {
    let p = params(19);
    for k in [
        key(ORIGIN, &ID, &[]),
        key(HEAD, &ID, &[]),
        key(LIFE, &ID, &[]),
        history(1),
        keys::champion(&ID),
        keys::principal(&ID),
    ] {
        let mut s = state();
        s.delete(&k).unwrap();
        unchanged(&s, &p, 1, DUE, codes::TARGET_INACTIVE);
    }
    for field in 0..5 {
        let mut altered = initial();
        match field {
            0 => altered.destination = [8; 32],
            1 => altered.dissolve_at = DUE - 1,
            2 => altered.constitution = [9; 32],
            3 => altered.recipient = [10; 32],
            _ => altered.per_day = 19,
        }
        let mut s = state();
        reveal(&mut s, 2, altered.clone(), initial().commitment(), 1);
        unchanged(&s, &p, 2, DUE, codes::TARGET_INACTIVE);
        let mut substitution = state();
        let altered_hash = altered.commitment();
        reveal(&mut substitution, 1, altered, altered_hash, 1);
        unchanged(&substitution, &p, 1, DUE, codes::TARGET_INACTIVE);
    }
    for (f, offset) in [(ORIGIN, 0), (ORIGIN, 32), (ORIGIN, 64), (HEAD, 0), (HEAD, 4), (HEAD, 8), (HEAD, 40)] {
        let mut s = state();
        let k = key(f, &ID, &[]);
        let mut raw = read(&s, &k).unwrap().unwrap();
        if f == ORIGIN && offset == 64 {
            raw[64..].copy_from_slice(&19u128.to_be_bytes());
        } else {
            raw[offset] ^= 1;
        }
        save(&mut s, &k, &raw).unwrap();
        unchanged(&s, &p, 1, DUE, codes::TARGET_INACTIVE);
    }
}
#[test]
fn notice_does_not_replace_existing_evidence_or_overflow_the_revision() {
    let p = params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
    for k in [history(2), key(NOTICE, &ID, &[])] {
        let mut s = state();
        save(&mut s, &k, &[9; 4]).unwrap();
        unchanged(&s, &p, 1, DUE, codes::TARGET_INACTIVE);
    }
    let mut s = state();
    let c = initial();
    reveal(&mut s, u32::MAX, c.clone(), c.commitment(), 1);
    unchanged(&s, &p, u32::MAX, DUE, codes::STALE_VERSION);
}
#[test]
fn no_payee_override_grant_sponsor_or_unbound_actor() {
    let p = params(19);
    let op = operation(1);
    assert_eq!(op.version(), 1);
    let value = op.to_value();
    assert!(ch::parse(ch::DISSOLVE, &value).is_ok());
    let Struct(mut fields) = value else { panic!() };
    assert_eq!(fields.len(), 2);
    fields.push(Value::b32(&HUMAN));
    let bad = Op::from_value(ch::DISSOLVE, &Struct(fields)).unwrap();
    let w = Signer::Wallet { address: ADDRESS };
    let mut s = state();
    for change in 0..6 {
        let mut h = header(&p);
        match change {
            0 => h.key_type = 2,
            1 => h.auth_ref = [1; 32],
            2 => h.principal = ZERO,
            3 => h.sponsor_ref = [2; 32],
            4 => h.fee_mode = 0,
            _ => {}
        }
        let mut o = Overlay::new(&s);
        assert!(matches!(
            handlers::run(&mut o, &cx(&h, &w, &p), if change == 5 { &bad } else { &op }),
            Err(Fail::Rule(_))
        ));
        assert!(o.diff().is_empty());
    }
    let mut o = Overlay::new(&s);
    let delegate = testkit::session(testkit::live_grant());
    assert_eq!(code_of(handlers::run(&mut o, &cx(&header(&p), &delegate, &p), &op)), codes::WALLET_ONLY_OP);
    assert!(o.diff().is_empty());
    s.delete(&keys::address_binding(&ADDRESS)).unwrap();
    unchanged(&s, &p, 1, DUE, codes::KEY_NOT_BOUND);
    for (status, kind, flags) in [(Principal::HELD, Principal::PERSON, 0), (Principal::ACTIVE, Principal::SHARED, 0)] {
        let mut s = state();
        typed::put(
            &mut s,
            &keys::principal(&HUMAN),
            &Principal { status, kind, flags, anchor: ADDRESS, wallets: 1, ..Default::default() },
        )
        .unwrap();
        unchanged(&s, &p, 1, DUE, codes::PRINCIPAL_INACTIVE);
    }
}

struct Interrupted<'a> {
    inner: Overlay<'a, State>,
    stop: Vec<u8>,
}
impl StateView for Interrupted<'_> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.inner.get(k)
    }
    fn range_counted(&self, p: &[u8], n: u64) -> Result<Entries, StateError> {
        self.inner.range_counted(p, n)
    }
}
impl StateWrite for Interrupted<'_> {
    fn set(&mut self, k: &[u8], v: Vec<u8>) -> Result<(), StateError> {
        if k == self.stop.as_slice() {
            return Err(StateError::Stale);
        }
        self.inner.set(k, v)
    }
    fn delete(&mut self, _: &[u8]) -> Result<(), StateError> {
        panic!("no deletion permitted")
    }
}
#[test]
fn write_failures_discard_the_whole_attempt_and_allow_exact_retry() {
    let p = params(19);
    let s = state();
    let roots = s.roots();
    for (i, stop) in writes(1).into_iter().enumerate() {
        let mut w = Interrupted { inner: Overlay::new(&s), stop };
        assert_eq!(
            execute(&mut w, &p, 1, DUE),
            Err(Fail::Stop(ExecError::State(AccessError::State(StateError::Stale))))
        );
        assert_eq!(w.inner.diff().len(), i);
        drop(w);
        assert_eq!(s.roots(), roots);
    }
    let mut retry = Overlay::new(&s);
    execute(&mut retry, &p, 1, DUE).unwrap();
    assert_eq!(retry.diff().len(), 5);
}
#[test]
fn protected_post_limit_edit_preserves_original_and_sparse_replay_needs_each_proof() {
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let mut s = state();
        let c = Charter { post_limit: 8, ..initial() };
        reveal(&mut s, 2, c, initial().commitment(), 1);
        let snapshot = s.roots();
        let recorder = Recorder::new(&s);
        let mut changes = Overlay::new(&recorder);
        let meter = Meter::unlimited();
        execute(&mut Metered::new(&mut changes, &recorder, &meter), &p, 2, DUE).unwrap();
        let diff = changes.into_diff();
        let set = recorder.keys();
        assert_eq!(set.len(), 11);
        assert_eq!(meter.handler_bytes(), 542);
        assert_eq!(ch::state_bytes(ch::DISSOLVE), Some(1024));
        assert_eq!(chain_tx::work::operation_base(&operation(2), &p.rules), Some(290_700));
        let mut sparse = s.witness(&set);
        let mut full = s.copy_full();
        let mut o = Overlay::new(&sparse);
        execute(&mut o, &p, 2, DUE).unwrap();
        assert_eq!(o.diff(), &diff);
        let sparse_diff = o.into_diff();
        sparse.apply(&sparse_diff).unwrap();
        full.apply(&diff).unwrap();
        assert_eq!(full.roots(), sparse.roots());
        let head = read(&full, &key(HEAD, &ID, &[])).unwrap().unwrap();
        assert_eq!(&head[..4], &1u32.to_be_bytes());
        assert_eq!(&head[4..8], &3u32.to_be_bytes());
        assert_eq!(head[40..], initial().commitment());
        for missing in &set {
            let mut subset = set.clone();
            subset.remove(missing);
            let witness = s.witness(&subset);
            // Omitting a key can still leave a proof of absence on an empty branch.
            // A read that really fails must never be interpreted as proof of absence.
            let mut o = Overlay::new(&witness);
            match witness.get(missing) {
                Err(e) => {
                    assert!(e.is_witness_gap());
                    assert!(matches!(execute(&mut o, &p, 2, DUE), Err(Fail::Stop(_))));
                    assert!(o.diff().is_empty());
                }
                Ok(value) => {
                    assert_eq!(value, s.get(missing).unwrap());
                    execute(&mut o, &p, 2, DUE).unwrap();
                    assert_eq!(o.diff(), &diff);
                }
            }
            let blocked = Unavailable { base: &s, key: missing };
            let mut broken = Overlay::new(&blocked);
            assert!(matches!(execute(&mut broken, &p, 2, DUE), Err(Fail::Stop(_))));
            assert!(broken.diff().is_empty());
        }
        assert_eq!(snapshot, s.roots());
        for v in 1..=2 {
            let mut missing = s.copy_full();
            missing.delete(&history(v)).unwrap();
            unchanged(&missing, &p, 2, DUE, codes::TARGET_INACTIVE);
        }
    }
}

struct Unavailable<'a> {
    base: &'a State,
    key: &'a [u8],
}
impl StateView for Unavailable<'_> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if k == self.key {
            return Err(StateError::Stale);
        }
        self.base.get(k)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        panic!("a closure must not walk the held list")
    }
}

#[test]
fn protected_revision_must_have_a_producer_and_post_limit_changes_require_mutability() {
    let p = params(19);
    let mut missing_producer = state();
    reveal(&mut missing_producer, 2, Charter { post_limit: 7, ..initial() }, initial().commitment(), 2);
    unchanged(&missing_producer, &p, 2, DUE, codes::TARGET_INACTIVE);
    let mut s = state();
    let locked = Charter { mutable: false, ..initial() };
    let digest = locked.commitment();
    let mut consent = FOUNDER.to_vec();
    consent.extend(digest);
    consent.extend(30u128.to_be_bytes());
    save(&mut s, &key(ORIGIN, &ID, &[]), &consent).unwrap();
    reveal(&mut s, 1, locked.clone(), digest, 1);
    execute(&mut s.copy_full(), &p, 1, DUE).unwrap();
    reveal(&mut s, 2, Charter { post_limit: 7, ..locked }, digest, 1);
    unchanged(&s, &p, 2, DUE, codes::TARGET_INACTIVE);
    let mut s = state();
    let mut old = current(&s, &ID).unwrap();
    old.resigned = true;
    for k in [key(LIFE, &ID, &[]), history(1)] {
        save(&mut s, &k, &old.bytes()).unwrap();
    }
    unchanged(&s, &p, 1, DUE, codes::TARGET_INACTIVE);
}

#[test]
fn notice_stamp_matches_known_v1_disclosure_at_the_exact_deadline() {
    let expected = concat!(
        "e15c000100000001",
        "43f6f8f58a7c7ab4725961fcb97ac07fd6d3c0cb2fa45bffe41798ac5dda0dca",
        "0606060606060606060606060606060606060606060606060606060606060606",
        "000001a3185c500a000001a3185c500a000000000000000a",
        "7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d"
    );
    let mut s = state();
    execute(&mut s, &params(19), 1, DUE).unwrap();
    let raw = s.get(&key(NOTICE, &ID, &[])).unwrap().unwrap();
    assert_eq!(raw.iter().map(|b| format!("{b:02x}")).collect::<String>(), expected);
}

#[test]
fn self_references_and_a_zero_default_are_not_valid_disclosures() {
    let p = params(19);
    for field in 0..3 {
        let mut bad = initial();
        match field {
            0 => bad.destination = ID,
            1 => bad.recipient = ID,
            _ => bad.elector = ID,
        }
        let mut s = state();
        let hash = bad.commitment();
        let mut origin = FOUNDER.to_vec();
        origin.extend(hash);
        origin.extend(30u128.to_be_bytes());
        save(&mut s, &key(ORIGIN, &ID, &[]), &origin).unwrap();
        reveal(&mut s, 1, bad, hash, 1);
        unchanged(&s, &p, 1, DUE, codes::TARGET_INACTIVE);
    }
    let draft = Charter { destination: ZERO, ..initial() };
    // No placeholder can name an unknown default after creation.
    assert!(!draft.valid());
}

mod obligations;

#[test]
fn an_unrelated_fee_payer_can_only_record_the_objective_trigger() {
    const PAYER: B32 = [81; 32];
    let wallet = [82; 20];
    let secondary = [83; 20];
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let mut s = state();
        actor(&mut s, PAYER, wallet, 0);
        crate::champions::prove(&mut s, &wallet).unwrap();
        // A normally bound second wallet is an equally valid notifier.
        let mut person = typed::get::<Principal, _>(&s, &keys::principal(&PAYER)).unwrap();
        person.wallets = 2;
        typed::put(&mut s, &keys::principal(&PAYER), &person).unwrap();
        typed::put(&mut s, &keys::bound_at(&PAYER, 1), &typed::BoundAt { address: secondary }).unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&secondary),
            &typed::AddressBinding { principal_id: PAYER, via: 1, ..Default::default() },
        )
        .unwrap();
        crate::champions::prove(&mut s, &secondary).unwrap();
        let charter = initial();
        for related in [ID, FOUNDER, HUMAN, charter.elector, charter.destination, charter.recipient] {
            assert_ne!(PAYER, related);
        }
        for wallet in [wallet, secondary] {
            let mut s = s.copy_full();
            let h = TxHeader { principal: PAYER, key_id: address_word(&wallet), ..header(&p) };
            let op = operation(1);
            op.check(&h, &p.rules).unwrap();
            let mut a = testkit::admitted(&h, &op);
            a.tx.network_id = p.rules.network_id;
            assert_eq!(a.policy_class(), Some(chain_tx::shared::class::POLICY));
            assert!(!a.shared_account_allowed_in(&p.rules));
            let signer = crate::signer::resolve_signed_in(&s, &p.rules, &a, DUE, &[]).unwrap();
            let at = |s: &mut dyn StateWrite, time_ms| {
                let block = Block { time_ms, ..BLOCK };
                handlers::run(s, &Cx { block: &block, ..cx(&h, &signer, &p) }, &op)
            };
            let before = s.roots();
            let mut early = Overlay::new(&s);
            assert_eq!(code_of(at(&mut early, DUE - 1)), 0x3105);
            assert!(early.diff().is_empty());
            assert_eq!(s.roots(), before);
            let mut ready = Overlay::new(&s);
            at(&mut ready, DUE).unwrap();
            let diff = ready.into_diff();
            assert_eq!(diff.len(), 5);
            for key in writes(1) {
                assert!(diff.contains_key(&key));
            }
            s.apply(&diff).unwrap();
            let receipt = read(&s, &key(NOTICE, &ID, &[])).unwrap().unwrap();
            assert_eq!(&receipt[36..68], &charter.destination);
            let after = s.roots();
            assert_eq!(code_of(at(&mut s, DUE + 1)), codes::TARGET_INACTIVE);
            assert_eq!(s.roots(), after);
        }
    }
}

#[test]
fn an_unbacked_champion_mark_stays_frozen_at_the_ordinary_payer_check() {
    let mut s = state();
    actor(&mut s, HUMAN, ADDRESS, chain_tx::champions::PRINCIPAL_CHAMPION);
    let p = params(19);
    let owner = crate::champions::of_signer(&s, &p.rules, &HUMAN, Some(ADDRESS)).unwrap().unwrap();
    let roots = s.roots();
    let result = crate::champions::check(&s, &testkit::NO_TDH, &owner, DUE);
    assert_eq!(code_of(result.map(|_| ())), codes::CHAMPION_FROZEN);
    assert_eq!(s.roots(), roots);
}

fn enrol_op(code: u16, previous: u32, enabled: bool) -> Op {
    let body = Struct(vec![Value::b32(&ID), Uint(previous.into()), Value::Bool(enabled)]);
    Op::from_value(code, &body).unwrap()
}

#[test]
fn notice_blocks_new_roles_and_keys_but_preserves_exits_and_existing_evidence() {
    use chain_tx::{champion_keys as ck, work};
    let release = Op::ChampionRelease(ck::ChampionRelease { champion: ID });
    // A valid LIST body shape, never a cryptographic assertion or a roster.
    let list = Op::ChampionList(Box::new(ck::ChampionList {
        champion: ID,
        seat_table: [9; 32],
        step: 1,
        seats: vec![1],
        out: vec![0],
        endorsers: vec![1],
        signature: vec![1; 96],
        ..Default::default()
    }));
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let mut s = state();
        let hw = header(&p);
        let author = Signer::Wallet { address: ADDRESS };
        let hf = TxHeader { principal: FOUNDER, key_id: address_word(&[2; 20]), ..header(&p) };
        let founder = Signer::Wallet { address: [2; 20] };
        let after = Block { time_ms: DUE + 1, ..BLOCK };
        let attendee = Cx { block: &after, ..cx(&hw, &author, &p) };
        let owner = Cx { block: &after, ..cx(&hf, &founder, &p) };
        let join = enrol_op(ch::WATCHER, 0, true);
        let leave = enrol_op(ch::WATCHER, 1, false);
        release.check(&hf, &p.rules).unwrap();
        list.check(&hw, &p.rules).unwrap();
        handlers::run(&mut s, &cx(&hw, &author, &p), &join).unwrap();
        let roster = keys::watcher(&ID, &HUMAN);
        let role = s.get(&roster).unwrap().unwrap();
        let mut untouched = Overlay::new(&s);
        assert_eq!(code_of(handlers::run(&mut untouched, &cx(&hw, &author, &p), &list)), codes::NOT_RELEASED);
        assert!(untouched.diff().is_empty());
        execute(&mut s, &p, 1, DUE).unwrap();
        assert_eq!(s.get(&roster).unwrap(), Some(role.clone()));
        let marker = key(NOTICE, &ID, &[]);
        let receipt = s.get(&marker).unwrap().unwrap();
        let roots = s.roots();
        let who = crate::champions::Whose { champion: ID, wallet: [1; 20], via_wallet: false };
        let held = crate::champions::check(&s, &testkit::NO_TDH, &who, DUE + 1);
        assert_eq!(code_of(held.map(|_| ())), codes::CHAMPION_PAUSED);
        assert_eq!(code_of(legacy_update(&s, &ID)), 0x3105);
        assert_eq!(code_of(amendments::creation_commitment(&s, &ID).map(|_| ())), codes::TARGET_INACTIVE);
        assert_eq!(code_of(amendments::mandate_version(&s, &ID).map(|_| ())), codes::TARGET_INACTIVE);
        assert_eq!(code_of(amendments::post_limit(&s, &ID).map(|_| ())), codes::TARGET_INACTIVE);
        for (context, body, work_at) in [
            (&owner, release.clone(), 40_500),
            // The joint LIST price includes cold authenticated draw
            // materialization before the same lifecycle refusal.
            (&attendee, list.clone(), 65_600 + 1_775_376),
            (&attendee, join.clone(), 253_700),
            (&attendee, enrol_op(ch::RUNNER, 0, true), 353_700),
            (&attendee, enrol_op(ch::EXECUTOR, 0, true), 253_700),
        ] {
            assert_eq!(work::operation_base(&body, &p.rules), Some(work_at));
            assert_eq!(work::admission_op_work(&body, &p.rules), Some(work_at));
            let mut rejected = Overlay::new(&s);
            assert_eq!(handlers::run(&mut rejected, context, &body), Err(Fail::field(codes::TARGET_INACTIVE, 1)));
            assert!(rejected.diff().is_empty());
            let sparse = Unavailable { base: &s, key: &marker };
            let mut missing = Overlay::new(&sparse);
            assert!(matches!(handlers::run(&mut missing, context, &body), Err(Fail::Stop(_))));
            assert!(missing.diff().is_empty());
        }
        assert_eq!(s.roots(), roots);
        assert_eq!(work::operation_base(&leave, &p.rules), Some(250_000));
        let mut exit = Overlay::new(&s);
        handlers::run(&mut exit, &attendee, &leave).unwrap();
        let diff = exit.into_diff();
        assert_eq!(diff.len(), 1);
        assert!(diff.contains_key(&roster));
        s.apply(&diff).unwrap();
        assert_ne!(s.get(&roster).unwrap(), Some(role));
        assert_eq!(s.get(&marker).unwrap(), Some(receipt));
        assert_eq!(code_of(handlers::run(&mut s, &attendee, &enrol_op(ch::WATCHER, 2, true))), codes::TARGET_INACTIVE);
    }
}

mod finding_absence;
