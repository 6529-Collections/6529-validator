//! Unsigned black-box controls for the candidate FeeStep. The synthetic
//! envelope cannot match an accepted executor frame.
use super::super::super::authority::{self as approvals, ApprovalClaims, VerifiedApproval};
use super::*;
use crate::fees::Charge;

const MAX_WORK: u64 = 1_000_000;
const CURRENT: u64 = 300_000;

mod integrity {
    //! Unsigned post-settlement controls. The same fee-step fixture that
    //! created a terminal event is replayed over a copy of its persisted state.
    use super::*;
    use std::collections::BTreeMap;

    fn persisted_growth(p: &Params, base: &State, after: &State) -> u64 {
        let before: BTreeMap<_, _> = base.entries().unwrap().into_iter().collect();
        let result: BTreeMap<_, _> = after.entries().unwrap().into_iter().collect();
        let mut overlay = Overlay::new(base);
        let meter = Meter::new(u64::MAX, 0, u64::from(p.rules.state_ru_per_byte));
        {
            let mut target = Metered::new(&mut overlay, base, &meter);
            for key in before.keys() {
                if !result.contains_key(key) {
                    target.delete(key).unwrap();
                }
            }
            for (key, value) in &result {
                if before.get(key) != Some(value) {
                    target.set(key, value.clone()).unwrap();
                }
            }
        }
        let mut restored = base.copy_full();
        restored.apply(&overlay.into_diff()).unwrap();
        assert_eq!(restored.roots(), after.roots());
        assert_eq!(restored.entries().unwrap(), after.entries().unwrap());
        meter.handler_bytes()
    }

    #[test]
    fn cold_persisted_bytes_include_the_whole_terminal_and_both_daily_records() {
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let p = profile(version);
            let (initial, list) = setup(5, &p);
            for key in [true, false] {
                for exhaust in [false, true] {
                    let mut s = initial.copy_full();
                    fee_context(&p, &list, key, |cx| {
                        let d = approved_term(cx);
                        let action = if key {
                            None
                        } else {
                            stored_term(&mut s, &d);
                            Some(direct(&s, cx, &d))
                        };
                        let before = s.copy_full();
                        let work = if exhaust { MAX_WORK + 1 } else { CURRENT };
                        let (code, charged) = pay(&mut s, cx, fixture(cx, d, action), work).unwrap();
                        assert_eq!(code, if exhaust { codes::WORK_EXHAUSTED } else { 0 });
                        let amount = if !key && !exhaust { PAY } else { 0 };
                        totals(&s, &p, charged.charge, amount);
                        let common = 218 + 159 + 126 + 151 + 102;
                        let committed = if exhaust {
                            0
                        } else if key {
                            616 + 106
                        } else {
                            1_510
                        };
                        let measured = persisted_growth(&p, &before, &s);
                        assert_eq!(measured, common + committed, "rule={version}, key={key}, exhausted={exhaust}");
                    });
                }
            }
        }
    }

    #[test]
    fn corrupt_terminal_is_not_a_valid_duplicate_and_never_charges_again() {
        let p = profile(19);
        let (mut s, list) = setup(5, &p);
        fee_context(&p, &list, false, |cx| {
            let d = approved_term(cx);
            stored_term(&mut s, &d);
            let a = direct(&s, cx, &d);
            let (code, _) = pay(&mut s, cx, fixture(cx, d, Some(a.clone())), CURRENT).unwrap();
            assert_eq!(code, 0);
            let key = terminal_key(&a.request.source);
            let correct = read(&s, &key).unwrap().unwrap();
            assert_eq!(correct.len(), 115);
            for mutation in 0..14 {
                let mut row = correct.clone();
                match mutation {
                    0 => row.truncate(114),
                    1 => row.push(0),
                    2 => row[0] = 0,
                    3 => row[0] = 2,
                    4 => row[2] ^= 1,
                    5 => row[3..35].fill(0),
                    6 => row[35] ^= 1,
                    7 => row[67..75].fill(0),
                    8 => row[67..75].fill(255),
                    9 => row[75..79].fill(255),
                    10 => row[82] = 1,
                    11 => row[98] ^= 1,
                    12 => row[99..115].fill(0),
                    _ => row[99..115].fill(255),
                }
                let mut damaged = s.copy_full();
                write(&mut damaged, &key, &row).unwrap();
                let roots = damaged.roots();
                let relay = Cx { tx_id: &[97; 32], ..*cx };
                let replay = fixture(&relay, d, Some(a.clone()));
                let outcome = pay(&mut damaged, &relay, replay, CURRENT);
                assert!(matches!(outcome, Err(Fail::Stop(_))), "mutation {mutation}");
                assert_eq!(damaged.roots(), roots, "mutation {mutation}");
            }
        });
    }
}

fn fee_context<T>(p: &Params, list: &dyn RosterLists, key: bool, f: impl FnOnce(&Cx<'_>) -> T) -> T {
    context(p, list, |base| {
        let h = TxHeader {
            rule_version: p.rules.version,
            principal: if key { VOTER } else { ID },
            key_type: if key { 1 } else { 2 },
            key_id: if key { address_word(&[VOTER[0]; 20]) } else { ids::key_id(2, &[223; 32]) },
            auth_ref: if key { ZERO32 } else { [224; 32] },
            not_before: NOW - 1,
            expires_at: NOW + 10_000,
            max_work: MAX_WORK,
            max_fee: CEILING / 10,
            fee_mode: 3,
            ..Default::default()
        };
        let block = Block { height: if key { 503 } else { 504 }, time_ms: NOW };
        let id = if key { [88; 32] } else { [89; 32] };
        let grant = typed::Capability {
            version: 1,
            grantor: ID,
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: ids::key_id(2, &[223; 32]),
            ops: vec![lifecycle::ACT],
            accept_mode: 1,
            not_before: NOW - 1,
            expires_at: NOW + 30 * DAY_MS - 1,
            status: typed::Capability::ACTIVE,
            created_height: 502,
            ..Default::default()
        };
        let actor = Signer::SessionKey { key_id: grant.grantee, grant_id: [224; 32], grant: Box::new(grant) };
        let signer = if key { base.signer } else { &actor };
        f(&Cx { header: &h, tx_id: &id, block: &block, signer, ..*base })
    })
}

fn approved_term(cx: &Cx<'_>) -> Committee {
    let selected = roster::Selection { day: DAY, term: 0, root: [217; 32], members: Vec::new() };
    let mut d = candidate(cx, &selected);
    d.at = Point { height: 503, transaction: 1, ordinal: 0 };
    d.bill.budget = ZERO32;
    d.bill.quote = ZERO32;
    d.bill.amount = cx.header.max_fee;
    d
}

fn direct(s: &State, cx: &Cx<'_>, d: &Committee) -> Action {
    let mut a = transfer(s, cx, d, 1, 0);
    a.charge.budget = ZERO32;
    a.charge.quote = ZERO32;
    a.charge.amount = cx.header.max_fee;
    a.hold = budget::Charge { op: APPLY, amount: 0, ..a.charge };
    a
}

fn fixture(cx: &Cx<'_>, key: Committee, a: Option<Action>) -> VerifiedApproval {
    let (op, at, source, payment) = match a.as_ref() {
        Some(a) => (lifecycle::ACT, a.request.at, a.request.source, Some(a.payments[0])),
        None => (wire::RESHARE, key.at, key.source, None),
    };
    let c = ApprovalClaims {
        op,
        at,
        source,
        payment,
        champion: ID,
        network: cx.params.network_id,
        asset: cx.params.currency_asset,
        term: key.term,
        revision: key.revision,
        tx_id: *cx.tx_id,
        max_fee: cx.header.max_fee,
        max_work: cx.header.max_work,
        expires_at: cx.header.expires_at,
        tip_per_ru: 0,
        max_bytes: cx.params.rules.max_tx_bytes as u32,
    };
    let value = approvals::synthetic_approval(cx, c, key, a).unwrap();
    assert!(!value.matches(cx));
    value
}

fn pay(s: &mut State, cx: &Cx<'_>, d: VerifiedApproval, work: u64) -> Result<(u16, Charge), Fail> {
    let size = if d.action().is_some() { 1049 } else { 1427 };
    let env = at(cx, cx.block.height, cx.block.time_ms);
    crate::tx::champion_trial(s, cx, &env, d, size, work)
}

fn terminal_key(source: &B32) -> Vec<u8> {
    KeyBuilder::new(ACTS).u8(4).b32(source).build()
}

fn fee_balance(s: &State, p: &Params) -> u128 {
    money::balance(s, HolderKind::Principal, &ID, &p.currency_asset).unwrap()
}

fn wallet(s: &State, p: &Params) -> u128 {
    money::balance(s, HolderKind::Address, &address_word(&[ID[0]; 20]), &p.currency_asset).unwrap()
}

fn rate(p: &Params, kind: u8) -> u128 {
    p.rules.fee_resource(kind, chain_tx::rules::SECTION_TXS).unwrap().1.min_base_fee
}

fn price(p: &Params, size: u128, work: u64) -> u128 {
    size * rate(p, chain_tx::rules::KIND_BYTES) + u128::from(work) * rate(p, chain_tx::rules::KIND_RU)
}

fn totals(s: &State, p: &Params, expected: u128, principal: u128) {
    assert_eq!(fee_balance(s, p), CEILING - expected);
    assert_eq!(wallet(s, p), 500 - principal);
    assert_eq!(money::balance(s, HolderKind::System, &crate::fees::fee_pool(), &p.currency_asset).unwrap(), expected);
    let shares = typed::get::<typed::FeeShares, _>(s, &keys::fee_shares()).unwrap();
    assert_eq!(shares.unassigned, expected);
    let state = typed::get::<Champion, _>(s, &keys::champion(&ID)).unwrap();
    assert_eq!(state.out_today, expected + principal);
    assert_eq!(fees::aggregate::current(s, &ID, NOW, &p.currency_asset, expected).unwrap(), (principal, expected));
}

fn exact(p: &Params, fee: Charge, size: u128, work: u64) -> u128 {
    let amount = price(p, size, work);
    assert_eq!(fee.base, amount);
    assert_eq!(fee.tip, 0);
    assert_eq!(fee.charge, amount);
    assert_eq!(fee.refund, price(p, size, MAX_WORK) - amount);
    assert_eq!(fee.ru_used, work);
    amount
}

fn assert_terminal(s: &State, source: &B32, status: u8, op: u16, principal: u128, fee: u128) {
    let receipt = read(s, &terminal_key(source)).unwrap().unwrap();
    assert_eq!(receipt.len(), 115);
    assert_eq!(receipt[0], status);
    assert_eq!(receipt[1..3], op.to_be_bytes());
    assert_eq!(receipt[35..67], ID);
    assert_eq!(receipt[83..99], principal.to_be_bytes());
    assert_eq!(receipt[99..115], fee.to_be_bytes());
}

fn stored_term(s: &mut State, d: &Committee) {
    committee::put_term(s, d).unwrap();
    assert_eq!(previous(s, &ID, 1).unwrap(), Some((*d, Vec::new())));
}

#[test]
fn v3_term_receipt_cannot_be_relabelled_or_reused_as_an_older_panel() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    fee_context(&p, &list, true, |cx| {
        let d = approved_term(cx);
        let record = Record { result: d, members: Vec::new() };
        let mut bytes = record.bytes();
        assert_eq!(bytes.len(), 510);
        assert_eq!(bytes[0], 3);
        assert_eq!(Record::parse(&bytes).unwrap(), record);
        bytes[0] = 2;
        assert!(Record::parse(&bytes).is_err());
        bytes[0] = 3;
        *bytes.last_mut().unwrap() = 3;
        assert!(Record::parse(&bytes).is_err());
        let mut changed = d;
        changed.bill.budget = [1; 32];
        assert!(committee::new_term(&s, &changed).is_err());
        stored_term(&mut s, &d);
        let before = s.roots();
        assert!(install(&mut s, cx, &d).is_err());
        assert_eq!(s.roots(), before);
    });
}

#[test]
fn explicit_key_and_payment_each_use_one_network_fee_and_no_quote() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(v);
        let (mut s, list) = setup(5, &p);
        let (key, key_fee) = fee_context(&p, &list, true, |cx| {
            let key = approved_term(cx);
            let (code, charge) = pay(&mut s, cx, fixture(cx, key, None), CURRENT).unwrap();
            assert_eq!(code, 0);
            let amount = exact(&p, charge, 1427, CURRENT);
            totals(&s, &p, amount, 0);
            assert_terminal(&s, &key.source, 1, wire::RESHARE, 0, amount);
            assert_eq!(previous(&s, &ID, 1).unwrap(), Some((key, Vec::new())));
            (key, amount)
        });
        fee_context(&p, &list, false, |cx| {
            let a = direct(&s, cx, &key);
            let approval = fixture(cx, key, Some(a.clone()));
            let (code, charge) = pay(&mut s, cx, approval, CURRENT).unwrap();
            assert_eq!(code, 0);
            let amount = exact(&p, charge, 1049, CURRENT);
            totals(&s, &p, key_fee + amount, PAY);
            assert_eq!(paid(&s, &p), PAY);
            assert_terminal(&s, &a.request.source, 1, lifecycle::ACT, PAY, amount);
            let before = s.roots();
            let replay = Cx { tx_id: &[92; 32], ..*cx };
            assert!(pay(&mut s, &replay, fixture(&replay, key, Some(a)), CURRENT).is_err());
            assert_eq!(s.roots(), before);
        });
    }
}

#[test]
fn exhausted_payment_rolls_back_the_child_and_keeps_one_terminal_fee() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    fee_context(&p, &list, false, |cx| {
        let d = approved_term(cx);
        stored_term(&mut s, &d);
        let a = direct(&s, cx, &d);
        let (code, charge) = pay(&mut s, cx, fixture(cx, d, Some(a.clone())), MAX_WORK + 1).unwrap();
        assert_eq!(code, codes::WORK_EXHAUSTED);
        let amount = exact(&p, charge, 1049, MAX_WORK);
        totals(&s, &p, amount, 0);
        assert_eq!(paid(&s, &p), 0);
        assert!(life::latest_wake(&s, &ID).unwrap().is_none());
        assert!(read(&s, &schedule::slot(&a.request)).unwrap().is_none());
        assert_terminal(&s, &a.request.source, 2, lifecycle::ACT, 0, amount);
        let before = s.roots();
        let replay = Cx { tx_id: &[93; 32], ..*cx };
        assert!(pay(&mut s, &replay, fixture(&replay, d, Some(a)), CURRENT).is_err());
        assert_eq!(s.roots(), before);
    });
}

#[test]
fn exhausted_appointment_records_a_fee_without_installing_an_unauthorized_success() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    fee_context(&p, &list, true, |cx| {
        let d = approved_term(cx);
        let (code, charge) = pay(&mut s, cx, fixture(cx, d, None), MAX_WORK + 1).unwrap();
        assert_eq!(code, codes::WORK_EXHAUSTED);
        let amount = exact(&p, charge, 1427, MAX_WORK);
        totals(&s, &p, amount, 0);
        assert_terminal(&s, &d.source, 2, wire::RESHARE, 0, amount);
        assert!(previous(&s, &ID, 1).unwrap().is_none());
        let before = s.roots();
        assert!(pay(&mut s, cx, fixture(cx, d, None), CURRENT).is_err());
        assert_eq!(s.roots(), before);
    });
}

#[test]
fn invalid_permission_limit_or_history_is_free_of_debits() {
    let p = profile(19);
    let (mut original, list) = setup(5, &p);
    fee_context(&p, &list, false, |cx| {
        let d = approved_term(cx);
        stored_term(&mut original, &d);
        let a = direct(&original, cx, &d);
        for reason in 0..7 {
            let mut s = original.fork();
            let mut rec = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
            match reason {
                0 => rec.paused = 1,
                1 => rec.daily_out_cap = price(&p, 1049, MAX_WORK) + PAY - 1,
                2 => {
                    rec.out_day = chain_tx::champions::utc_day(NOW);
                    rec.out_today = 1;
                }
                3 => {
                    let k = KeyBuilder::new(0xe156).b32(&ID).u64(DAY.into()).build();
                    write(&mut s, &k, &0u128.to_be_bytes()).unwrap();
                }
                4 => {
                    let k = KeyBuilder::new(ACTS).u8(2).b32(&ID).u64(DAY.into()).b32(&p.currency_asset).build();
                    write(&mut s, &k, &1u128.to_be_bytes()).unwrap();
                }
                5 => {
                    let k = keys::session_key(&ID, &d.key_id);
                    let mut key = typed::get::<typed::SessionKey, _>(&s, &k).unwrap();
                    key.revoked_height = 503;
                    typed::put(&mut s, &k, &key).unwrap();
                }
                _ => {
                    let remove = CEILING - price(&p, 1049, MAX_WORK) + 1;
                    money::debit(&mut s, HolderKind::Principal, &ID, &p.currency_asset, remove).unwrap();
                }
            }
            typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
            let before = s.roots();
            let approval = fixture(cx, d, Some(a.clone()));
            assert!(pay(&mut s, cx, approval, CURRENT).is_err(), "case {reason}");
            assert_eq!(s.roots(), before, "case {reason}");
        }
    });
}

#[test]
fn cold_direct_payment_at_exact_authorized_capacity_releases_the_unused_reserve() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    fee_context(&p, &list, false, |cx| {
        let d = approved_term(cx);
        stored_term(&mut s, &d);
        let a = direct(&s, cx, &d);
        let mut rec = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
        rec.daily_out_cap = PAY + price(&p, 1049, MAX_WORK);
        typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
        let (code, fee) = pay(&mut s, cx, fixture(cx, d, Some(a)), CURRENT).unwrap();
        assert_eq!(code, 0);
        let amount = exact(&p, fee, 1049, CURRENT);
        assert!(amount + PAY < rec.daily_out_cap);
        totals(&s, &p, amount, PAY);
    });
}

#[test]
fn no_synthetic_control_or_unfunded_context_is_a_live_approval() {
    let p = profile(19);
    let (s, list) = setup(5, &p);
    fee_context(&p, &list, true, |cx| {
        let key = approved_term(cx);
        let before = s.roots();
        let approval = fixture(cx, key, None);
        assert!(verify_network_fee(&s, approval, cx, price(&p, 1427, MAX_WORK)).is_err());
        assert_eq!(s.roots(), before);
    });
}

mod reopen;

mod economics05 {
    use super::*;

    #[test]
    fn ceiling_at_native_reserve_and_one_unit_below() {
        for rule in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let p = profile(rule);
            let (mut s, list) = setup(5, &p);
            fee_context(&p, &list, true, |cx| {
                let reserve = price(&p, 1427, MAX_WORK);
                let start = s.roots();
                let mut h = (*cx.header).clone();
                h.max_fee = reserve - 1;
                let low = Cx { header: &h, ..*cx };
                let proof = fixture(&low, approved_term(&low), None);
                let result = pay(&mut s, &low, proof, CURRENT);
                assert!(matches!(result, Err(Fail::Rule(r)) if r.code == chain_tx::codes::FEE_UNCOVERED));
                assert_eq!(s.roots(), start);
                h.max_fee = reserve;
                let at_cap = Cx { header: &h, ..*cx };
                let proof = fixture(&at_cap, approved_term(&at_cap), None);
                let (code, fee) = pay(&mut s, &at_cap, proof, CURRENT).unwrap();
                assert_eq!(code, 0);
                assert_eq!(fee.charge + fee.refund, reserve);
                assert!(fee.refund > 0);
                let paid = exact(&p, fee, 1427, CURRENT);
                totals(&s, &p, paid, 0);
            });
        }
    }

    #[test]
    fn proof_drift_and_existing_fee_path_leave_state_untouched() {
        let p = profile(19);
        let (mut s, list) = setup(5, &p);
        fee_context(&p, &list, true, |cx| {
            let make = || fixture(cx, approved_term(cx), None);
            let prior = s.roots();
            for case in 0..8 {
                let mut h = (*cx.header).clone();
                match case {
                    0 => h.max_fee -= 1,
                    1 => h.max_work -= 1,
                    2 => h.expires_at -= 1,
                    3 => h.tip_per_ru = 1,
                    4 => h.fee_mode = 1,
                    5 => h.sponsor_ref = [8; 32],
                    6 => h.not_before = cx.block.time_ms + 1,
                    _ => h.rule_version -= 1,
                }
                let shifted = Cx { header: &h, ..*cx };
                assert!(pay(&mut s, &shifted, make(), CURRENT).is_err(), "case {case}");
                assert_eq!(s.roots(), prior);
            }
            let env = at(cx, cx.block.height, cx.block.time_ms);
            // A synthetic approval may exercise the fixture, never a live
            // execution branch without the authenticated transaction position.
            assert!(crate::tx::champion_position_trial(&mut s, cx, &env, CURRENT).is_err());
            assert_eq!(s.roots(), prior);
            for (size, work) in [(0, CURRENT), (p.rules.max_tx_bytes + 1, CURRENT), (1427, 0)] {
                let result = crate::tx::champion_trial(&mut s, cx, &env, make(), size, work);
                assert!(result.is_err());
                assert_eq!(s.roots(), prior);
            }
            let rates = crate::fees::FeeRules::v1();
            let block = crate::fees::BlockFees {
                fee_rules: &rates,
                base_fees: rates.first_base_fees(),
                ru_so_far: 0,
                proposer: ([0; 32], [0; 32]),
            };
            let step = crate::fees::FeeStep::new(&block, false, &p.rules);
            let busy = Cx { fee: Some(&step), ..*cx };
            assert!(pay(&mut s, &busy, make(), CURRENT).is_err());
            assert!(step.terms().is_none());
            assert_eq!(s.roots(), prior);
        });
    }
}
