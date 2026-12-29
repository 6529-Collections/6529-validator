//! These tests inject an already compared decision and approved quote.
//! No wallet signatures or committee attestations are produced here.
use super::super::Freeze;
use super::*;
use crate::{
    consensus::RosterLists,
    handlers::champion_lifecycle as life,
    meter::{Meter, Metered},
    money,
    params::Params,
    tdh::HeldLists,
    typed::{self, AddressBinding, Champion, ChampionRelease, ChampionStore, Principal, Provider},
    Block, EntryOrdinal, Signer,
};
use chain_state::{
    keys::{self, HolderKind},
    state::StateView,
    Entries, State, StateError,
};
use chain_tx::{
    ai_ops,
    champions::{DAY_MS, PRINCIPAL_CHAMPION},
    hash::address_word,
    ids,
    rules::Rules,
    versions, TxHeader,
};
use std::cell::Cell;

mod closing_inputs;
mod counted_writer;

const ID: B32 = [205; 32];
const TARGET: B32 = [206; 32];
const RUNNER: B32 = [207; 32];
const AUDITOR: B32 = [208; 32];
const VOTER: B32 = [209; 32];
const DAY: u32 = 20_800;
const NOW: u64 = DAY as u64 * DAY_MS + 100_000;
const PAY: u128 = 7;
const WORK: u64 = 2_200_000;
const CEILING: u128 = 100_000_000_000_000_000_000;

fn profile(v: u32) -> Params {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=v {
        r.version = n;
        r.define(versions::definition(n).unwrap());
        if let Some(values) = versions::entry_params(n) {
            r.apply_params(&values).unwrap();
        }
    }
    if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.issuance_start_day = 20_810;
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    }
    Params::new(r)
}

// The pending scheduler reserves 2.2M units. Neither native profile can
// admit it. Exercise the queue under a hypothetical system slice only.
fn pending_capacity_fixture(version: u32) -> Params {
    let mut r = Rules::clone(&profile(version).rules);
    assert_eq!(r.system_work_bps, 1_000);
    assert_eq!(r.system_work_ru(), 2_000_000);
    r.system_work_bps = 1_100;
    assert_eq!(r.system_work_ru(), WORK);
    Params::new(r)
}

fn native_pending_refusal(quote: u64, expected: u16) {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let available = p.rules.system_work_ru();
        assert_eq!(available, 2_000_000);
        assert!(available < WORK);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = transfer(&s, cx, &d, 1, quote);
            prepare(&mut s, &p, &a, quote, NOW + 500);
            let poll = snapshot(a.request.digest, lifecycle::ACT);
            let before = s.roots();
            let priced = budget::close_ru(&s, cx, &a.charge);
            if quote > available {
                assert!(matches!(priced, Err(Fail::Rule(e)) if e.code == expected));
            } else {
                assert_eq!(priced.unwrap(), quote);
            }
            authority::fixture::with_act(cx, &a, &d, Some(&poll.ballot), || {
                let result = act(&mut s, cx, &a, Some(&poll));
                assert!(
                    matches!(&result, Err(Fail::Rule(e)) if e.code == expected),
                    "version {version}, quote {quote}, result {result:?}"
                );
            });
            assert_eq!(s.roots(), before);
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount);
            assert_eq!(paid(&s, &p), 0);
        });
    }
}

#[test]
fn native_system_slice_rejects_an_oversize_close_quote() {
    native_pending_refusal(WORK, codes::NOT_AUTHORIZED_FOR_OBJECT);
}

#[test]
fn native_system_slice_rejects_an_underfunded_reservation() {
    for quote in [200_000, 2_000_000] {
        native_pending_refusal(quote, codes::LIMIT);
    }
}

fn setup(n: u8, p: &Params) -> (State, impl RosterLists + 'static) {
    let mut s = State::new();
    let accounts: Vec<_> = (1..=n).map(|i| [i; 32]).collect();
    for who in accounts.iter().copied().chain([ID, TARGET, RUNNER, AUDITOR, VOTER]) {
        let anchor = [who[0]; 20];
        let principal = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            anchor,
            flags: if who == ID { PRINCIPAL_CHAMPION } else { 0 },
            ..Default::default()
        };
        typed::put(&mut s, &keys::principal(&who), &principal).unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&anchor),
            &AddressBinding { principal_id: who, via: 1, ..Default::default() },
        )
        .unwrap();
    }
    let charter = lifecycle::Charter {
        document: [2; 32],
        constitution: [4; 32],
        kind: 1,
        recipient: TARGET,
        destination: TARGET,
        elector: VOTER,
        per_act: 20,
        per_day: 400,
        dissolve_at: u64::MAX,
        ..Default::default()
    };
    let mut life = 1u32.to_be_bytes().to_vec();
    life.extend([0, 0]);
    life.extend(charter.bytes());
    write(&mut s, &KeyBuilder::new(0xe150).b32(&ID).build(), &life).unwrap();
    typed::put(
        &mut s,
        &keys::champion(&ID),
        &Champion { founder: VOTER, charter_hash: charter.commitment(), daily_out_cap: CEILING, ..Default::default() },
    )
    .unwrap();
    typed::put(&mut s, &keys::champion_release(&ID), &ChampionRelease { time_ms: NOW - 1, slot: 9 }).unwrap();
    // Public record fixtures only. These rows never authorize a
    // committee, a draw, or an action by themselves.
    let group = [223; 32];
    let key_id = ids::key_id(2, &group);
    let grant_id = [224; 32];
    let term = typed::ChampionTermKey { key_id, grant_id, time_ms: NOW - 1 };
    typed::put(&mut s, &keys::champion_term_key(&ID, 0), &term).unwrap();
    let key = typed::SessionKey {
        key_type: 2,
        public_key: group.to_vec(),
        grant_id,
        status: typed::SessionKey::ACTIVE,
        added_height: 502,
        ..Default::default()
    };
    typed::put(&mut s, &keys::session_key(&ID, &key_id), &key).unwrap();
    let grant = typed::Capability {
        version: 1,
        grantor: ID,
        grantee_kind: chain_tx::ops::GRANTEE_KEY,
        grantee: key_id,
        ops: vec![lifecycle::ACT],
        accept_mode: 1,
        not_before: NOW - 1,
        expires_at: NOW + 30 * DAY_MS - 1,
        status: typed::Capability::ACTIVE,
        created_height: 502,
        ..Default::default()
    };
    typed::put(&mut s, &keys::capability(&grant_id), &grant).unwrap();
    let cid = [&[1, 85, 18, 32][..], &[9; 32]].concat();
    typed::put(
        &mut s,
        &keys::champion_store(&ID, 0),
        &ChampionStore { version: 1, cid, size_bytes: 30, updated_ms: NOW - 10, ..Default::default() },
    )
    .unwrap();
    for (who, code) in [(RUNNER, lifecycle::RUNNER), (AUDITOR, lifecycle::WATCHER)] {
        let k = KeyBuilder::new(0xe151).b32(&ID).u16(code).b32(&who).build();
        let mut record = 1u32.to_be_bytes().to_vec();
        record.extend(u64::from(DAY).to_be_bytes());
        record.extend([0, 1]);
        write(&mut s, &k, &record).unwrap();
        typed::put(
            &mut s,
            &keys::provider(&address_word(&[who[0]; 20])),
            &Provider {
                status: ai_ops::status::ACTIVE,
                version: 1,
                offers: ai_ops::offer::VM,
                keys: vec![0],
                ..Default::default()
            },
        )
        .unwrap();
    }
    for who in [RUNNER, AUDITOR] {
        let account = address_word(&[who[0]; 20]);
        let public_key = [who[0] - 30; 32];
        typed::put(
            &mut s,
            &keys::serving_key(&account, 0),
            &typed::ServingKey { public_key, active_from: NOW - 1, retired_at: 0 },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::serving_key_owner(&public_key),
            &typed::ServingKeyOwner { provider: account, key_index: 0 },
        )
        .unwrap();
        chain_state::records::write(
            &mut s,
            &keys::runner_opt_in(&ID, &who),
            vec![Value::Uint(1), Value::Uint(DAY.into()), Value::Uint(0), Value::Uint(1)],
        )
        .unwrap();
    }
    money::credit(&mut s, HolderKind::Principal, &ID, &p.currency_asset, CEILING).unwrap();
    money::credit(&mut s, HolderKind::Address, &address_word(&[ID[0]; 20]), &p.currency_asset, 500).unwrap();
    let list = roster::fixture(&mut s, DAY, &accounts);
    (s, list)
}

fn context<T>(p: &Params, list: &dyn RosterLists, f: impl FnOnce(&Cx<'_>) -> T) -> T {
    let address = [VOTER[0]; 20];
    let header = TxHeader {
        rule_version: p.rules.version,
        principal: VOTER,
        key_type: 1,
        key_id: address_word(&address),
        fee_mode: 3,
        expires_at: NOW + 10_000,
        ..Default::default()
    };
    f(&Cx {
        header: &header,
        tx_id: &[83; 32],
        signer: &Signer::Wallet { address },
        block: &Block { height: 503, time_ms: NOW },
        params: p,
        tdh: &HeldLists::new(),
        rosters: list,
        meter: &Meter::unlimited(),
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    })
}

fn at<'a>(cx: &'a Cx<'_>, height: u64, time_ms: u64) -> Env<'a> {
    Env { block: Block { height, time_ms }, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal }
}

fn candidate(cx: &Cx<'_>, roster: &roster::Selection) -> Committee {
    let source = [215; 32];
    Committee {
        network: cx.params.network_id,
        champion: ID,
        source,
        day: roster.day,
        term: roster.term,
        draw_seats: 4,
        floor: 4,
        threshold: 3,
        revision: 1,
        roster_root: roster.root,
        commitments: [222; 32],
        group_key: [223; 32],
        key_id: ids::key_id(2, &[223; 32]),
        grant_id: [224; 32],
        authority: [225; 32],
        transcript: [226; 32],
        at: Point { height: cx.block.height, transaction: 1, ordinal: 0 },
        bill: budget::Charge {
            champion: ID,
            subject: source,
            budget: [218; 32],
            quote: [219; 32],
            term: roster.term,
            revision: 1,
            op: wire::RESHARE,
            amount: 9,
        },
    }
}

fn snapshot(digest: B32, op: u16) -> Proposal {
    Proposal {
        version: 1,
        op,
        source: [213; 32],
        ballot: Ballot {
            champion: ID,
            digest,
            opens: NOW,
            closes: NOW + 10,
            expires: NOW + 9_000,
            mode: 2,
            quorum_bps: 5000,
            candidates: vec![],
            voters: vec![(VOTER, 3)],
            recused: vec![],
        },
    }
}

fn transfer(s: &State, cx: &Cx<'_>, d: &Committee, i: u8, work: u64) -> Action {
    let p = cx.params;
    let mut request = Request {
        network: p.network_id,
        champion: ID,
        version: 1,
        source: [213; 32],
        at: Point { height: cx.block.height, transaction: 2 + u32::from(i), ordinal: 0 },
        committee_source: d.source,
        authority_at: d.at,
        term: d.term,
        revision: d.revision,
        roster_root: d.roster_root,
        digest: ZERO32,
        wake: u64::from(DAY),
        index: u16::from(i),
        leaf: life::memory(s, &ID).unwrap(),
        runner: RUNNER,
        auditor: AUDITOR,
        expires: NOW + 9_500,
    };
    let payment = Payment { recipient: TARGET, amount: PAY, mandate: 0 };
    let asset = p.currency_asset;
    request.digest = payment::body(&request, &payment).digest(&p.network_id, &asset, &ID, 1);
    let charge = budget::Charge {
        champion: ID,
        subject: request.digest,
        term: d.term,
        revision: d.revision,
        budget: d.bill.budget,
        quote: [50 + i; 32],
        op: lifecycle::ACT,
        amount: (u128::from(work) * budget::ru_price(s, p).unwrap()).max(15),
    };
    let hold = budget::Charge { op: APPLY, quote: [90 + i; 32], amount: budget::hold_cost(s, p).unwrap(), ..charge };
    Action { request, asset, charge, hold, payments: vec![payment] }
}

fn prepare(s: &mut State, p: &Params, a: &Action, work: u64, until: u64) {
    let left = budget::remaining(s, &a.charge).unwrap();
    budget::seed(s, &a.charge, left, NOW..until, 20, work, p).unwrap();
    budget::seed(s, &a.hold, left, NOW..NOW + 10_000, 0, 0, p).unwrap();
}

fn cast(d: &B32, choice: u8) -> Value {
    Value::Struct(vec![Value::b32(d), Value::Uint(choice.into())])
}

fn receipt(d: &B32) -> Vec<u8> {
    KeyBuilder::new(DONE).b32(d).build()
}

fn paid(s: &State, p: &Params) -> u128 {
    money::balance(s, HolderKind::Address, &address_word(&[TARGET[0]; 20]), &p.currency_asset).unwrap()
}

// Count calls that reach the underlying state, including the growth
// meter's own reads. The elapsed time is diagnostic, never a rule input.
struct Reads<'a> {
    base: &'a State,
    calls: Cell<u64>,
}
impl StateView for Reads<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.calls.set(self.calls.get() + 1);
        StateView::get(self.base, key)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Err(StateError::TooLarge)
    }
}
fn measure<T>(
    s: &mut State,
    p: &Params,
    name: &str,
    bound: u64,
    op: impl FnOnce(&mut dyn StateWrite) -> Result<T, Fail>,
) -> T {
    let base = Reads { base: s, calls: Cell::new(0) };
    let mut overlay = Overlay::new(&base);
    let meter = Meter::new(u64::MAX, 0, u64::from(p.rules.state_ru_per_byte));
    let begin = std::time::Instant::now();
    let value = op(&mut Metered::new(&mut overlay, &base, &meter))
        .unwrap_or_else(|error| panic!("champion {name} rule={} failed {error:?}", p.rules.version));
    let us = begin.elapsed().as_micros();
    let changes = overlay.into_diff();
    let bytes = meter.handler_bytes();
    eprintln!(
        "champion {name} rule={} reads={} touched={} bytes={bytes} growth_ru={} elapsed_us={us}",
        p.rules.version,
        base.calls.get(),
        changes.len(),
        meter.ru_used()
    );
    assert!(bytes <= bound, "{name} exceeded {bound} bytes with {bytes}");
    s.apply(&changes).unwrap();
    value
}

fn activate_fixture(s: &mut State, cx: &Cx<'_>) -> Committee {
    let selection = roster::select(s, cx, &ID).unwrap();
    let d = candidate(cx, &selection);
    budget::seed(s, &d.bill, CEILING, NOW..NOW + 10_000, 0, 0, cx.params).unwrap();
    authority::fixture::with_committee(cx, &d, &selection, || {
        assert_eq!(measure(s, cx.params, "committee", 8_023, |s| install(s, cx, &d)), d.at);
    });
    assert_eq!(budget::remaining(s, &d.bill).unwrap(), CEILING - d.bill.amount);
    d
}

fn schedule(s: &mut State, cx: &Cx<'_>, d: &Committee, a: &Action, p: &Proposal) {
    authority::fixture::with_act(cx, a, d, Some(&p.ballot), || {
        measure(s, cx.params, "pending", 7_296, |s| act(s, cx, a, Some(p)));
    });
    measure(s, cx.params, "vote", 135, |s| vote(s, cx, &cast(&a.request.digest, 1)));
}

pub(crate) use timers::paid_hold;

fn frozen_until(s: &mut State, end: u64) {
    Freeze { since: NOW + 1, until: end, proposal: [88; 32], apply_created: NOW, ..Default::default() }
        .store(s, &ID)
        .unwrap();
}

#[test]
fn ordinary_unsigned_input_never_admits_an_authority_or_mutates_balances() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let roster = roster::select(&s, cx, &ID).unwrap();
        let d = candidate(cx, &roster);
        let before = s.roots();
        assert!(matches!(install(&mut s,cx,&d),Err(Fail::Rule(e)) if e.code==codes::NOT_RELEASED));
        assert_eq!(s.roots(), before);
        authority::fixture::with_committee(cx, &d, &roster, || {
            assert!(install(&mut s, cx, &d).is_err());
        });
        assert_eq!(s.roots(), before);
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 0);
        prepare(&mut s, &p, &a, 0, NOW + 1_000);
        let before = s.roots();
        assert!(matches!(act(&mut s,cx,&a,None),Err(Fail::Rule(e)) if e.code==codes::NOT_RELEASED));
        assert_eq!(s.roots(), before);
        assert_eq!(paid(&s, &p), 0);
    });
}

#[test]
fn current_roster_does_not_replace_an_earlier_decision_or_pay_twice() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (mut s, list) = setup(64, &p);
        context(&p, &list, |cx| {
            let roster = roster::select(&s, cx, &ID).unwrap();
            let d = activate_fixture(&mut s, cx);
            let before = s.roots();
            assert_eq!(install(&mut s, cx, &d).unwrap(), d.at);
            assert_eq!(previous(&s, &ID, 1).unwrap(), Some((d, roster.members.clone())));
            assert!(previous(&s, &ID, 2).unwrap().is_none());
            for mut wrong in [
                Committee { source: [210; 32], ..d },
                Committee { threshold: d.threshold - 1, ..d },
                Committee { day: d.day + 1, ..d },
                Committee { at: Point { ordinal: 1, ..d.at }, ..d },
                Committee { bill: budget::Charge { amount: 1, ..d.bill }, ..d },
            ] {
                assert!(install(&mut s, cx, &wrong).is_err());
                wrong.revision = 2;
                assert!(install(&mut s, cx, &wrong).is_err());
            }
            assert_eq!(s.roots(), before);
            assert_eq!(fees::daily(&s, &ID, NOW, &p.currency_asset).unwrap(), Some(d.bill.amount));
            let a = transfer(&s, cx, &d, 1, 0);
            prepare(&mut s, &p, &a, 0, NOW + 1_000);
            let before = s.roots();
            for field in 0..6 {
                let mut altered = a.clone();
                match field {
                    0 => altered.request.authority_at.transaction += 1,
                    1 => altered.request.committee_source = [11; 32],
                    2 => altered.request.revision = 2,
                    3 => altered.request.roster_root = [16; 32],
                    4 => altered.request.at.ordinal = 1,
                    _ => altered.request.source = [19; 32],
                }
                authority::fixture::with_act(cx, &a, &d, None, || assert!(act(&mut s, cx, &altered, None).is_err()));
                assert_eq!(s.roots(), before);
            }
            authority::fixture::with_act(cx, &a, &d, None, || {
                measure(&mut s, &p, "immediate", 2_142, |s| act(s, cx, &a, None));
            });
            assert_eq!(paid(&s, &p), PAY);
            let fee = d.bill.amount + a.charge.amount;
            assert_eq!(fees::daily(&s, &ID, NOW, &p.currency_asset).unwrap(), Some(fee));
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - fee - PAY);
            assert_eq!(money::balance(&s, HolderKind::Principal, &ID, &p.currency_asset).unwrap(), CEILING - fee);
            let after = s.roots();
            assert!(act(&mut s, cx, &a, None).is_err());
            assert_eq!(s.roots(), after);
        });
    }
}

#[test]
fn history_turnover_preserves_the_exact_position_and_continuity() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, WORK);
        let original = committee::historical(&s, &a.request).unwrap();
        let mut following = original.clone();
        following.result.revision = 2;
        following.result.source = [112; 32];
        following.result.bill.revision = 2;
        following.result.bill.subject = following.result.source;
        following.result.bill.quote = [113; 32];
        following.result.commitments = [114; 32];
        following.result.at.height += 1;
        assert!(following.check_transition(Some(&original)).is_err());
        following.result.term = 1;
        following.result.bill.term = 1;
        // The previous grant cannot be reused even with identical members.
        assert!(following.check_transition(Some(&original)).is_err());
        following.result.group_key = [115; 32];
        following.result.key_id = ids::key_id(2, &following.result.group_key);
        following.result.grant_id = [116; 32];
        following.result.transcript = [117; 32];
        following.check_transition(Some(&original)).unwrap();
        following.members.pop();
        following.check_transition(Some(&original)).unwrap();
        let mut stale = following.clone();
        stale.result.grant_id = original.result.grant_id;
        assert!(stale.check_transition(Some(&original)).is_err());
        let mut wrong = following.clone();
        wrong.result.threshold = 2;
        assert!(wrong.check_transition(Some(&original)).is_err());
        let mut alternate = following.clone();
        alternate.result.draw_seats = 7;
        alternate.result.threshold = 5;
        alternate.result.floor = 6;
        alternate.check_transition(Some(&original)).unwrap();
        // Synthetic committed successor, only for the historical consumer.
        committee::store(&mut s, &following).unwrap();
        write(&mut s, &KeyBuilder::new(LATEST).b32(&ID).build(), &2u32.to_be_bytes()).unwrap();
        assert_eq!(committee::historical(&s, &a.request).unwrap(), original);
        let late = Request { at: following.result.at, ..a.request };
        assert!(committee::historical(&s, &late).is_err());
        assert!(committee::admission(&s, cx, &a, None).is_err());
        assert_eq!(previous(&s, &ID, 1).unwrap(), Some((d, original.members)));
    });
}

#[test]
fn exact_record_lengths_and_bounds_are_part_of_the_state_contract() {
    let p = profile(19);
    let (mut s, list) = setup(64, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let mut a = transfer(&s, cx, &d, 1, WORK);
        let original = committee::historical(&s, &a.request).unwrap();
        let mut partial = s.fork();
        partial.delete(&KeyBuilder::new(HISTORY).b32(&ID).u32(1).u8(1).build()).unwrap();
        assert!(matches!(previous(&partial, &ID, 1), Err(Fail::Stop(_))));
        let mut orphan = s.fork();
        orphan.delete(&KeyBuilder::new(HISTORY).b32(&ID).u32(1).build()).unwrap();
        assert!(matches!(previous(&orphan, &ID, 1), Err(Fail::Stop(_))));
        let mut bytes = original.bytes();
        assert_eq!(bytes.len(), 7_166);
        assert_eq!(Record::parse(&bytes).unwrap(), original);
        for n in [0, 1, 64, 128, bytes.len() - 1] {
            assert!(Record::parse(&bytes[..n]).is_err());
        }
        let offset = bytes.len() - 64 * 104 - 1;
        bytes[offset] = 65;
        assert!(Record::parse(&bytes).is_err());
        bytes[offset] = 64;
        bytes.push(0);
        assert!(Record::parse(&bytes).is_err());
        a.payments.resize(8, a.payments[0]);
        let q = Scheduled { action: a, due: NOW + 1, work: WORK };
        let mut bytes = q.bytes();
        assert_eq!(bytes.len(), 1_123);
        assert_eq!(Scheduled::parse(&bytes).unwrap(), q);
        for n in [0, 1, 32, 64, bytes.len() - 1] {
            assert!(Scheduled::parse(&bytes[..n]).is_err());
        }
        let offset = bytes.len() - 16 - 8 * 52 - 1;
        bytes[offset] = 9;
        assert!(Scheduled::parse(&bytes).is_err());
        bytes[offset] = 8;
        bytes.push(0);
        assert!(Scheduled::parse(&bytes).is_err());
    });
}

#[test]
fn vote_requires_an_approved_immutable_snapshot_and_a_current_binding() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let digest = [151; 32];
        let mut prop = snapshot(digest, lifecycle::CONSTITUTION);
        let body = cast(&digest, 1);
        assert!(vote(&mut s, cx, &body).is_err());
        prop.ballot.recused = vec![RUNNER];
        prop.ballot.voters.insert(0, (RUNNER, 1));
        open(&mut s, cx, &prop).unwrap();
        let before = s.roots();
        assert!(open(&mut s, cx, &prop).is_err());
        assert!(vote(&mut s, cx, &cast(&digest, 3)).is_err());
        assert_eq!(s.roots(), before);
        let mut alternate = s.fork();
        alternate.delete(&keys::address_binding(&[VOTER[0]; 20])).unwrap();
        assert!(vote(&mut alternate, cx, &body).is_err());
        vote(&mut s, cx, &body).unwrap();
        let cast_root = s.roots();
        assert!(vote(&mut s, cx, &body).is_err());
        assert_eq!(s.roots(), cast_root);
        for (champion, version, op, when) in [
            (TARGET, 1, prop.op, NOW + 10),
            (ID, 2, prop.op, NOW + 10),
            (ID, 1, lifecycle::MANDATE, NOW + 10),
            (ID, 1, prop.op, NOW + 9),
            (ID, 1, prop.op, prop.ballot.expires),
        ] {
            assert_eq!(winner(&s, &champion, &digest, version, op, when).unwrap(), None);
        }
        assert_eq!(winner(&s, &ID, &digest, 1, prop.op, NOW + 10).unwrap(), Some(digest));
    });
}

#[test]
fn later_payment_failure_rolls_back_the_budget_slot_and_charge_together() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 0);
        prepare(&mut s, &p, &a, 0, NOW + 100);
        let user = keys::principal(&TARGET);
        let mut person = typed::get::<Principal, _>(&s, &user).unwrap();
        person.status = Principal::MERGED;
        typed::put(&mut s, &user, &person).unwrap();
        let before = s.roots();
        authority::fixture::with_act(cx, &a, &d, None, || assert!(act(&mut s, cx, &a, None).is_err()));
        assert_eq!(s.roots(), before);
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount);
        person.status = Principal::ACTIVE;
        typed::put(&mut s, &user, &person).unwrap();
        authority::fixture::with_act(cx, &a, &d, None, || act(&mut s, cx, &a, None).unwrap());
        assert_eq!(paid(&s, &p), PAY);
    });
}

mod aggregate;
mod census;
mod cold;
mod ingress_checks;
mod service;
mod snapshot_ref;
mod tally96;
mod term;
mod timers;
mod trial;
