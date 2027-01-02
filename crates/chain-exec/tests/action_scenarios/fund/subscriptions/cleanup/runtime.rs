//! The first chain's definitions on synthetic dates, followed by a local
//! currency change. This entry can never enter a release schedule.
use super::*;
use chain_exec::{
    consensus::{self, Cx8},
    numbers,
    params::EpochClock,
    system,
};
use chain_tx::{
    rules::FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH,
    schedule::{Entry, Schedule},
};

const KEY: [u8; 2] = [0x1c, 3];
const TOTAL: u128 = 13 * COIN + 1;
#[path = "requests.rs"]
mod requests;

pub(crate) fn change() -> (Schedule, u64, Params) {
    let before = crate::authority::first_chain_with_handles();
    let mut rows = before.entries().to_vec();
    let last = rows.last().unwrap();
    let old = before.rules_at(last.activation_slot).unwrap();
    assert_eq!(old.version, 21);
    let day = (T / DAY + 4) as u32;
    let at = u64::from(day) * DAY;
    let slot = last.activation_slot + (at - last.activation_time_ms) / u64::from(old.slot_ms);
    let mut new = old.clone();
    new.min_tx_rule_version = SWITCH;
    new.issuance_start_day = day;
    new.currency_asset = ids::asset_6529();
    let previous = old.params();
    let delta = new.params().into_iter().filter(|v| !previous.contains(v)).collect();
    rows.push(Entry::new(SWITCH, delta, slot, at));
    let clock = Schedule::new(rows, old.network_id);
    assert_eq!(clock.check(), Vec::<String>::new());
    assert!(actions::active(clock.rules_at(slot - 1).unwrap()));
    let rules = clock.rules_at(slot).unwrap().clone();
    assert_eq!(rules.version, SWITCH);
    assert!(!actions::active(&rules));
    assert!(!rules.accepts_op(0x1880, 1) && !rules.accepts_op(0x1884, 1));
    let p = Params { activation_day: old.issuance_start_day, epochs: EpochClock::of(&clock).unwrap(), rules };
    (clock, slot, p)
}

fn started() -> (Run, B32, B32, Schedule, u64, Params) {
    started_with(|_| {})
}

pub(crate) fn numbered_run(clock: &Schedule, slot: u64, n: u8) -> Run {
    let mut run = Run::with_rules(n, clock.rules_at(slot - 1).unwrap().clone());
    // Give every synthetic funded principal and wallet its ordinary position
    // so the original phases can account for the entire remaining supply.
    for i in 1..=n {
        numbers::assign(&mut run.s, numbers::kind::PRINCIPAL, &ZERO32, &person(i), 1).unwrap();
        numbers::assign(&mut run.s, numbers::kind::ADDRESS, &ZERO32, &addr(i), 1).unwrap();
    }
    let funds = Asset {
        kind: 1,
        decimals: 18,
        cap: chain_econ::SUPPLY_CAP,
        issued: 2 * u128::from(n) * BAL + 71,
        burned: 71,
        symbol: "$fake6529".into(),
        ..Default::default()
    };
    let asset = run.cur();
    typed::put(&mut run.s, &keys::asset(&asset), &funds).unwrap();
    assert_eq!(supply(&run.s, &asset), funds);
    run
}

fn started_with(prepare: impl FnOnce(&mut Run)) -> (Run, B32, B32, Schedule, u64, Params) {
    let (clock, slot, p) = crate::fund::switch_change();
    let mut run = numbered_run(&clock, slot, 10);
    let asset = run.cur();
    let funds = supply(&run.s, &asset);
    typed::put(
        &mut run.s,
        &keys::randao_state(),
        &typed::RandaoState { mix: [11; 32], last_epoch: 3, oldest_epoch: 1, genesis_mix: [12; 32] },
    )
    .unwrap();
    prepare(&mut run);
    let (mut x, w, esc) = signed_accounts(run);
    assert_eq!(funds.issued, 20 * BAL + 71);
    assert_eq!(supply(&x.s, &asset), funds);
    assert_eq!(count(&x.s), Ok(6));
    assert_eq!(x.s.get(&KEY).unwrap(), None);
    let fees = money::balance(&x.s, HolderKind::System, &fees::fee_pool(), &asset).unwrap();
    assert_eq!(fees, x.paid.iter().sum::<u128>() + x.person_paid.iter().sum::<u128>());
    assert!(fees > 0);
    let cx = Cx8::bare(&clock, slot);
    assert_eq!(consensus::slot::switch_at(&mut x.s, &cx, slot - 1, x.height).unwrap(), None);
    let result = consensus::slot::switch_at(&mut x.s, &cx, slot, x.height).unwrap().unwrap();
    let prices = p.switch_work(p.is_linear()).unwrap();
    let fixed = chain_econ::switch::step_work_at(0, &prices);
    // OutboxState, the standing counter, AccountCount and PotCount.
    assert_eq!(result.work, fixed + prices.switch_jobs() + 3 * p.rules.prices().read());
    assert_eq!(result.burned, fees);
    assert_eq!(x.s.get(&KEY).unwrap(), Some(cursor_bytes(0, 6)));
    assert_eq!(supply(&x.s, &asset), Asset { burned: funds.burned + fees, ..funds });
    let fresh = supply(&x.s, &p.currency_asset);
    assert_eq!((fresh.issued, fresh.burned), (0, 0));
    x.height += 1;
    (x, w, esc, clock, slot, p)
}

fn cursor_bytes(next: u64, stop: u64) -> Vec<u8> {
    [&[0x1c, 3, 0, 1][..], &next.to_be_bytes(), &stop.to_be_bytes()].concat()
}

fn walk(s: &dyn StateView, p: &Params, budget: u64) -> (switch::Deleted, Diff) {
    let mut overlay = Overlay::new(s);
    let deleted = switch::deletion_in(&mut overlay, budget, p).unwrap().unwrap();
    (deleted, overlay.into_diff())
}

pub(crate) fn replay_walk(
    x: &mut Run,
    p: &Params,
    budget: u64,
    key: &[u8],
    marker: Option<Vec<u8>>,
) -> switch::Deleted {
    let reads = Recorder::new(&x.s);
    let batch = walk(&reads, p, budget);
    let diff = &batch.1;
    let mut touched = reads.keys();
    touched.extend(diff.keys().cloned());
    let (a, r) = x.s.roots();
    let mut witness = State::decode_witness(&x.s.witness(&touched).encode_witness(), &a, &r).unwrap();
    assert_eq!(walk(&witness, p, budget), batch);
    reopened(&x.s, x.height, Some(diff), Some(&batch), |s, after| {
        if after {
            assert_eq!(s.get(key).unwrap(), marker);
            assert_ne!(walk(s, p, budget).1, *diff);
            None
        } else {
            Some(walk(s, p, budget))
        }
    });
    x.s.apply(diff).unwrap();
    witness.apply(diff).unwrap();
    assert_eq!(witness.roots(), x.s.roots());
    x.height += 1;
    batch.0
}

fn standing_payment(x: &mut Run) -> B32 {
    use chain_tx::{schema::Value::Bytes as B, standing as st};
    let leaf = st::sha(&[&[0][..], &person(2)].concat());
    let size = 1u32.to_be_bytes();
    let root = st::sha(&[&[2][..], &size, &leaf].concat());
    let node = S(vec![N(38), L(vec![]), B([&root[..], &size].concat())]);
    let rate = 25 * COIN;
    let pay =
        S(vec![b(x.cur()), N(rate), N(1), N(1), N(10 * rate), z(), B(vec![]), N(0), L(vec![node]), L(vec![]), z()]);
    ids::object_id(&x.request(1, person(1), (st::OPEN, 1), pay, 0), 0, keys::family::STANDING_PAY)
}

#[test]
fn standing_then_accounts_then_pot_use_distinct_chunks_before_numbered_wallets() {
    let mut standing = ZERO32;
    let mut pot = ZERO32;
    let (mut x, w, esc, _, _, p) = started_with(|x| {
        standing = standing_payment(x);
        pot = market::class_id(&crate::seed::funded_pot(x, 4), 1);
    });
    let asset = x.cur();
    let amount = |x: &Run, id: &B32| money::balance(&x.s, HolderKind::Escrow, id, &asset).unwrap();
    let initial = supply(&x.s, &asset);
    let main = switch::cursor(&x.s).unwrap().unwrap();
    let fresh = supply(&x.s, &p.currency_asset);
    let prices = p.rules.prices();
    let (read, absent) = (prices.read(), prices.absent());
    let mut burned = 0;
    assert_eq!((amount(&x, &standing), amount(&x, &pot)), (250 * COIN, 4 * COIN));
    assert_eq!(
        x.s.get(&[0x1c, 5]).unwrap().unwrap(),
        [&[0x1c, 5, 0, 1][..], &0u64.to_be_bytes(), &1u64.to_be_bytes()].concat()
    );
    for (key, expect, work) in [
        (keys::st_retirement(), 250 * COIN, 5 * read),
        (KEY.to_vec(), TOTAL, absent + 21 * read),
        (vec![0x1c, 5], 4 * COIN, 3 * absent + 6 * read),
    ] {
        assert!(x.s.get(&key).unwrap().is_some());
        let d = replay_walk(&mut x, &p, u64::MAX, &key, None);
        assert_eq!((d.work, d.burned, d.finished), (work, expect, false));
        assert!(d.units.is_empty());
        burned += expect;
        assert_eq!(supply(&x.s, &asset), Asset { burned: initial.burned + burned, ..initial.clone() });
        assert_eq!(supply(&x.s, &p.currency_asset), fresh);
        assert_eq!(switch::cursor(&x.s).unwrap(), Some(main));
        assert_eq!(amount(&x, &standing), 0);
        assert_eq!(amount(&x, &pot), if key == [0x1c, 5] { 0 } else { 4 * COIN });
        let remaining = if key == keys::st_retirement() { (5 * COIN + 1, 6 * COIN) } else { (0, 0) };
        assert_eq!((custody(&x, w, 4), custody(&x, esc, 1)), remaining);
        println!("NFT_ORDERED_SWITCH|key={}|work={work}|burn={expect}|root={}", hex(&key), hex(&x.s.roots().0));
    }
    let ordinary = switch::deletion_in(&mut x.s, u64::MAX, &p).unwrap().unwrap();
    assert!(ordinary.finished);
    assert_eq!(burned + ordinary.burned + initial.burned, initial.issued);
    assert_eq!(supply(&x.s, &asset), Asset { burned: initial.issued, ..initial });
    assert_eq!(supply(&x.s, &p.currency_asset), fresh);
    assert_eq!(switch::deletion_in(&mut x.s, u64::MAX, &p).unwrap(), None);
}

#[test]
fn bounded_deletion_reopens_and_hands_back_the_unchanged_ordinary_cursor() {
    let (mut x, w, esc, clock, slot, p) = started();
    let old = x.cur();
    let before = supply(&x.s, &old);
    let primary = switch::cursor(&x.s).unwrap().unwrap();
    let prices = p.rules.prices();
    let fixed = prices.absent() + 3 * prices.read();
    let each = chain_tx::work::from_reads(UNIT, 0, prices.read());
    assert_eq!(each, p.switch_work(p.is_linear()).unwrap().number());
    let mut all = x.s.fork();
    let cx = Cx8::bare(&clock, slot);
    let env = Env {
        block: Block { height: x.height, time_ms: clock.slot_start_ms(slot).unwrap() },
        params: &p,
        tdh: &x.lists,
        entry_ordinal: &EntryOrdinal::new(),
    };
    let (one, settle) = system::deletion_then_settle(&mut all, &env, &cx, p.rules.system_work_ru()).unwrap();
    let one = one.unwrap();
    assert_eq!((one.work, one.burned, one.finished), (fixed + 6 * each, TOTAL, false));
    assert_eq!(settle, Default::default());
    assert_eq!(all.get(&KEY).unwrap(), None);
    assert_eq!(switch::cursor(&all).unwrap(), Some(primary));
    // The system step also advances standing randomness. Apply the same
    // independent side effect on the interrupted path.
    chain_exec::handlers::standing::seed_apply(&mut x.s, &env).unwrap();

    let mut last = 0;
    let mut gross = 0;
    for (budget, next, amount) in [
        (0, 1, 5 * COIN + 1),
        (fixed + each, 2, 0),
        (fixed + each + 1, 4, 2 * COIN),
        (fixed + each, 5, 6 * COIN),
        (u64::MAX, 6, 0),
    ] {
        assert_eq!(x.s.get(&KEY).unwrap(), Some(cursor_bytes(last, 6)));
        let marker = (next < 6).then(|| cursor_bytes(next, 6));
        let d = replay_walk(&mut x, &p, budget, &KEY, marker);
        assert_eq!((d.work, d.burned, d.finished), (fixed + (next - last) * each, amount, false));
        gross += amount;
        assert_eq!(supply(&x.s, &old).burned, before.burned + gross);
        assert_eq!(switch::cursor(&x.s).unwrap(), Some(primary));
        last = next;
    }
    assert_eq!(gross, TOTAL);
    assert_eq!(x.s.roots(), all.roots());
    assert_eq!((custody(&x, w, 4), custody(&x, w, 1), custody(&x, esc, 1)), (0, 0, 0));
    let unchanged = supply(&x.s, &p.currency_asset);
    assert_eq!((unchanged.burned, unchanged.issued), (0, 0));
    let mut ordinary = x.s.fork();
    let expected = switch::deletion_with(
        &mut ordinary,
        u64::MAX,
        u64::from(p.system_chunk_items),
        &p.switch_work(p.is_linear()).unwrap(),
        p.is_linear(),
        p.pools(),
    )
    .unwrap()
    .unwrap();
    let actual = switch::deletion_in(&mut x.s, u64::MAX, &p).unwrap().unwrap();
    assert_eq!(actual.units, expected.units);
    assert_eq!(actual.burned, expected.burned);
    assert_eq!(actual.finished, expected.finished);
    // The three preceding cursors are absent. The AI walk still checks
    // its cursor and two empty positions before delegating to P61.
    let table = p.switch_work(p.is_linear()).unwrap();
    let probes = 3 * prices.absent() + 2 * table.share() + table.block();
    assert_eq!(actual.work, expected.work + probes);
    assert_eq!(x.s.roots(), ordinary.roots());
    assert!(actual.finished);
    let retired = supply(&x.s, &old);
    assert_eq!(retired.issued, retired.burned);
    assert_eq!(supply(&x.s, &p.currency_asset), unchanged);
    assert_eq!(switch::deletion_in(&mut x.s, u64::MAX, &p).unwrap(), None);
    println!(
        "NFT_ACCOUNT_SWITCH|fixed={fixed}|each={each}|work={}|amount={gross}|root={}",
        one.work,
        hex(&all.roots().0)
    );
}

#[test]
fn bad_account_cursor_or_index_stops_before_committing_any_burn() {
    let (x, _, _, _, _, p) = started();
    let unmodified = x.s.roots();
    let refused = |key: &[u8], value: Option<Vec<u8>>| {
        let mut copy = x.s.fork();
        match value {
            None => copy.delete(key).unwrap(),
            Some(bytes) => copy.set(key, bytes).unwrap(),
        }
        let roots = copy.roots();
        let mut overlay = Overlay::new(&copy);
        assert!(matches!(switch::deletion_in(&mut overlay, u64::MAX, &p), Err(ExecError::Invariant(_))));
        assert_eq!(copy.roots(), roots);
    };
    refused(&KEY, Some(cursor_bytes(6, 6)));
    refused(&KEY, Some(cursor_bytes(0, 5)));
    refused(&KEY, Some(cursor_bytes(0, 7)));
    refused(&KEY, Some(cursor_bytes(0, 6)[..19].to_vec()));
    let mut version = cursor_bytes(0, 6);
    version[3] = 2;
    refused(&KEY, Some(version));
    refused(&keys::currency_switch(), None);
    refused(&count_key(), None);
    refused(&list(4), None);
    let mut item = x.s.get(&list(4)).unwrap().unwrap();
    item[36] = 0;
    refused(&list(4), Some(item.clone()));
    item[36] = 1;
    item[4..36].fill(0);
    refused(&list(4), Some(item));
    assert_eq!(x.s.roots(), unmodified);
}

#[test]
fn an_empty_account_list_adds_no_phase_or_burn() {
    let (clock, slot, p) = change();
    let mut run = Run::with_rules(1, clock.rules_at(slot - 1).unwrap().clone());
    let cx = Cx8::bare(&clock, slot);
    let receipt = consensus::slot::switch_at(&mut run.s, &cx, slot, 5).unwrap().unwrap();
    assert_eq!(receipt.burned, 0);
    assert_eq!(run.s.get(&KEY).unwrap(), None);
    assert_eq!(run.s.get(&count_key()).unwrap(), None);
    let first = switch::deletion_in(&mut run.s, 0, &p).unwrap().unwrap();
    assert_eq!(first.units.len(), 1);
    assert_eq!(first.burned, 0);
    assert_eq!(run.s.get(&KEY).unwrap(), None);
}

fn finish_numbered(state: &mut State, p: &Params, original: &Asset) {
    let old = ids::asset_fake6529();
    let fresh = supply(state, &p.currency_asset);
    assert_eq!((fresh.issued, fresh.burned), (0, 0));
    assert_eq!(&supply(state, &old), original);
    let ordinary = switch::deletion_in(state, u64::MAX, p).unwrap().unwrap();
    assert!(ordinary.finished);
    assert_eq!(ordinary.burned, 2 * BAL);
    assert_eq!(supply(state, &old), Asset { burned: original.issued, ..original.clone() });
    assert_eq!(supply(state, &p.currency_asset), fresh);
    assert_eq!(switch::deletion_in(state, u64::MAX, p).unwrap(), None);
}

#[test]
fn no_instruments_leaves_both_funded_holders_for_the_ordinary_phase() {
    let (clock, slot, p) = change();
    let mut run = numbered_run(&clock, slot, 1);
    let original = supply(&run.s, &run.cur());
    let cx = Cx8::bare(&clock, slot);
    assert_eq!(consensus::slot::switch_at(&mut run.s, &cx, slot, 5).unwrap().unwrap().burned, 0);
    for key in [keys::st_retirement(), KEY.to_vec(), vec![0x1c, 5]] {
        assert_eq!(run.s.get(&key).unwrap(), None);
    }
    finish_numbered(&mut run.s, &p, &original);
}

#[test]
fn the_budget_and_item_cap_each_stop_a_large_sparse_index() {
    let (clock, slot, p) = change();
    let mut run = numbered_run(&clock, slot, 1);
    let original = supply(&run.s, &run.cur());
    let cap = u64::from(p.system_chunk_items);
    let end = cap + 1;
    // Capacity fixture only. Empty entries model the list positions that
    // survive refusal of drafts. The signed cases above cover all transfers.
    for n in 0..end {
        let w = chain_tx::hash::keccak256(&n.to_be_bytes());
        run.s.set(&list(n), [&[0x1b, 0x49, 0, 1][..], &w, &[1]].concat()).unwrap();
    }
    run.s.set(&count_key(), [&[0x1b, 0x4a, 0, 1][..], &end.to_be_bytes()].concat()).unwrap();
    let cx = Cx8::bare(&clock, slot);
    assert_eq!(consensus::slot::switch_at(&mut run.s, &cx, slot, 5).unwrap().unwrap().burned, 0);
    let fixed = p.rules.prices().absent() + 3 * p.rules.prices().read();
    let row = chain_tx::work::from_reads(UNIT, 0, p.rules.prices().read());
    let budget = p.rules.system_work_ru();
    let reach = (budget - fixed).div_ceil(row);
    assert!(reach > 1 && reach < cap);
    for (available, limit) in [(budget, reach), (u64::MAX, cap)] {
        let mut state = run.s.fork();
        let d = switch::deletion_in(&mut state, available, &p).unwrap().unwrap();
        assert_eq!((d.work, d.burned, d.finished), (fixed + limit * row, 0, false));
        assert_eq!(state.get(&KEY).unwrap(), Some(cursor_bytes(limit, end)));
        assert_eq!(supply(&state, &run.cur()), original);
        let d = switch::deletion_in(&mut state, u64::MAX, &p).unwrap().unwrap();
        assert_eq!((d.work, d.burned, d.finished), (fixed + (end - limit) * row, 0, false));
        assert_eq!(state.get(&KEY).unwrap(), None);
        assert_eq!(state.get(&count_key()).unwrap(), run.s.get(&count_key()).unwrap());
        assert_eq!(switch::cursor(&state).unwrap(), switch::cursor(&run.s).unwrap());
        finish_numbered(&mut state, &p, &original);
    }
    println!("NFT_ACCOUNT_BOUND|budget={budget}|stop={reach}|cap={cap}");
}
