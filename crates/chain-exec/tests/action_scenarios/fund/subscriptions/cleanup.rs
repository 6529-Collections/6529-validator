//! The original NF9.9 arithmetic fixture uses a private, invalid cursor.
//! The runtime suite below exercises the separate dormant switch path.
use super::*;
use chain_econ::switch::Cursor;
use chain_exec::{
    consensus::NoRosters,
    handlers::Cx,
    meter::Meter,
    signer::Signer,
    switch,
    typed::{Asset, Balance, CurrencySwitch},
    ExecError, Fail,
};
use chain_state::{Overlay, StateWrite};
use chain_tx::hash::hex;
#[path = "cleanup/guards.rs"]
mod guards;
#[path = "cleanup/runtime.rs"]
pub(in crate::fund) mod runtime;

const UNIT: u64 = 1_500;
// Deliberately outside the accepted phases. Use the cursor's next and
// sub_end to keep the position and bound in the same commit as the burn.
const TRIAL: u8 = u8::MAX;

fn count_key() -> Vec<u8> {
    keys::KeyBuilder::new(0x1b4a).build()
}
fn list(n: u64) -> Vec<u8> {
    keys::KeyBuilder::new(0x1b49).u64(n).build()
}
fn count(s: &dyn StateView) -> Result<u64, ExecError> {
    let Some(raw) = s.get(&count_key()).map_err(records::AccessError::State)? else { return Ok(0) };
    let [0x1b, 0x4a, 0, 1, value @ ..] = raw.as_slice() else {
        return Err(ExecError::Invariant("invalid account count header"));
    };
    Ok(u64::from_be_bytes(value.try_into().map_err(|_| ExecError::Invariant("invalid account count"))?))
}
fn holder(w: &B32, i: u8) -> B32 {
    ids::derived_id(w, i.into(), 0x1b40)
}
fn listed(s: &dyn StateView, n: u64) -> Result<B32, ExecError> {
    let row = s.get(&list(n)).map_err(records::AccessError::State)?;
    let Some([0x1b, 0x49, 0, 1, work @ .., index]) = row.as_deref() else {
        return Err(ExecError::Invariant("missing or invalid account list entry"));
    };
    let w: B32 = work.try_into().map_err(|_| ExecError::Invariant("invalid account work"))?;
    if w == ZERO32 || *index == 0 {
        return Err(ExecError::Invariant("empty account reference"));
    }
    Ok(holder(&w, *index))
}

fn begin(s: &mut State, day: u32) {
    assert!(!switch::under_way(s).unwrap());
    let stop = count(s).unwrap();
    if stop != 0 {
        let c = Cursor { phase: TRIAL, retired: ids::asset_fake6529(), day, sub_end: stop, ..Cursor::default() };
        assert!(c.check().is_err());
        typed::put(s, &keys::currency_switch(), &CurrencySwitch::from(c)).unwrap();
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Batch {
    next: u64,
    burned: u128,
    work: u64,
    changes: Diff,
}

// Match P61 3.6's first unit and stop before starting another once the
// budget or item limit is reached. Count only the proposed phase's work.
fn chunk(s: &dyn StateView, start: u64, budget: u64, limit: u32) -> Result<Option<Batch>, ExecError> {
    let Some(mut c) = switch::cursor(s)? else { return Ok(None) };
    if c.phase != TRIAL
        || c.retired != ids::asset_fake6529()
        || c.next >= c.sub_end
        || c.sub_end != count(s)?
        || limit == 0
    {
        return Err(ExecError::Invariant("invalid trial account cursor"));
    }
    if c.next != start {
        return Ok(None);
    }
    let mut overlay = Overlay::new(s);
    let (mut burned, mut work) = (0u128, 0u64);
    while c.next < c.sub_end && c.next - start < u64::from(limit) && (work == 0 || work < budget) {
        let account = listed(&overlay, c.next)?;
        // This helper already burns the deleted amount, even when part of
        // the balance was reserved for refunds.
        let n = switch::delete_retired(&mut overlay, HolderKind::Escrow, &account)?;
        burned = burned.checked_add(n).ok_or(ExecError::Invariant("account burn overflow"))?;
        c.next += 1;
        work += UNIT;
    }
    if c.next == c.sub_end {
        records::remove(&mut overlay, &keys::currency_switch())?;
    } else {
        typed::put(&mut overlay, &keys::currency_switch(), &CurrencySwitch::from(c))?;
    }
    Ok(Some(Batch { next: c.next, burned, work, changes: overlay.into_diff() }))
}

fn apply(x: &mut Run, start: u64, budget: u64, limit: u32, next: u64, expected: u128) {
    let run = |state: &dyn StateView| chunk(state, start, budget, limit).unwrap();
    let rec = Recorder::new(&x.s);
    let batch = run(&rec).unwrap();
    assert_eq!((batch.next, batch.burned, batch.work), (next, expected, (next - start) * UNIT));
    let mut touched = rec.keys();
    touched.extend(batch.changes.keys().cloned());
    let (a, r) = x.s.roots();
    let mut witness = State::decode_witness(&x.s.witness(&touched).encode_witness(), &a, &r).unwrap();
    assert_eq!(run(&witness).as_ref(), Some(&batch));
    // Reopen the file store before and after each commit. A stale start
    // cannot charge again, even after the last chunk removes the cursor.
    reopened(&x.s, x.height, Some(&batch.changes), Some(&batch), |s, _| run(s));
    x.s.apply(&batch.changes).unwrap();
    witness.apply(&batch.changes).unwrap();
    x.height += 1;
    assert_eq!(witness.roots(), x.s.roots());
    assert_eq!(run(&x.s), None);
    println!("ACCOUNT_CHUNK|{start}|{next}|{}|{expected}|{}", batch.work, hex(&x.s.roots().0));
}

fn supply(s: &State, asset: &B32) -> Asset {
    let row: Asset = typed::get(s, &keys::asset(asset)).unwrap();
    let total: u128 = s
        .entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| k.starts_with(&keys::family::BALANCE.to_be_bytes()) && k.ends_with(asset))
        .map(|(_, v)| typed::from_value::<Balance>(&v).unwrap().amount)
        .sum();
    assert_eq!(total, row.issued - row.burned);
    row
}

fn signed_accounts(mut x: Run) -> (Run, B32, B32) {
    let cur = x.cur();
    assert_eq!(cur, ids::asset_fake6529());
    assert_eq!(HolderKind::Escrow as u8, 5);
    let w = declaration(&mut x);
    for i in [4, 2, 7, 1] {
        x.pay(1, 0x1880, vault(w, cur, i, 8));
    }
    x.attempt(1, 0x1880, vault(w, cur, 1, 8), 0x3880);
    edition(&mut x, w, 0);
    let esc = offered(&mut x);
    x.pay(2, 0x1881, amount(w, 4, cur, 5 * COIN + 1));
    x.pay(2, 0x1881, amount(w, 2, cur, 3 * COIN));
    x.pay(2, 0x1881, amount(w, 1, cur, 2 * COIN));
    x.pay(3, 0x1882, S(vec![b(w), N(4), N(1), N(3 * COIN)]));
    x.pay(3, 0x1882, S(vec![b(w), N(2), N(1), N(3 * COIN)]));
    x.now += 1000;
    x.pay(3, 0x1882, S(vec![b(w), N(2), N(2), N(0)]));
    assert_eq!(custody(&x, w, 2), 0);
    x.pay(6, 0x1885, buy(esc, cur, 3, 6 * COIN));
    x.now = T + 2 * DAY;
    x.pay(9, 0x1889, settle(esc, 3));
    assert_eq!(custody(&x, esc, 1), 6 * COIN);
    let row = x.s.get(&keys::KeyBuilder::new(0x1b40).b32(&esc).u8(1).build()).unwrap().unwrap();
    // The three BE128 counters follow the opening time and permissions.
    assert_eq!(&row[80..96], &(6 * COIN).to_be_bytes());
    assert_eq!(&row[96..112], &0u128.to_be_bytes());
    assert_eq!(&row[112..128], &(6 * COIN).to_be_bytes());
    (x, w, esc)
}

fn fixture() -> (Run, B32, B32) {
    let (mut x, w, esc) = signed_accounts(Run::new());
    let cur = x.cur();
    // Match the synthetic opening balances. Keep a prior burn, an unrelated
    // escrow and a second asset at the same holder as controls.
    let live = ids::asset_6529();
    money::credit(&mut x.s, HolderKind::Escrow, &[99; 32], &cur, 8 * COIN).unwrap();
    money::credit(&mut x.s, HolderKind::Escrow, &holder(&esc, 1), &live, 7 * COIN).unwrap();
    for (asset, symbol, issued, burned) in
        [(cur, "$fake6529", 20 * BAL + 8 * COIN + 71, 71), (live, "$6529", 7 * COIN, 0)]
    {
        typed::put(
            &mut x.s,
            &keys::asset(&asset),
            &Asset {
                kind: 1,
                decimals: 18,
                cap: chain_econ::SUPPLY_CAP,
                issued,
                burned,
                symbol: symbol.into(),
                ..Default::default()
            },
        )
        .unwrap();
        supply(&x.s, &asset);
    }
    (x, w, esc)
}

// No action calendar admits the retired profile. Probe the handler on
// a disposable overlay, never admit a request under modified rules.
fn probe<T>(x: &Run, who: u8, switched: bool, call: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> T) -> (T, Diff) {
    let mut projected = x.p.clone();
    if switched {
        projected.rules.currency_asset = ids::asset_6529();
        assert!(!actions::active(&projected.rules));
    }
    let reads = Recorder::new(&x.s);
    let mut overlay = Overlay::new(&reads);
    let cx = Cx {
        header: &TxHeader { principal: person(who), key_id: addr(who), ..Default::default() },
        tx_id: &[72; 32],
        signer: &Signer::Wallet { address: wallet(who).address() },
        block: &Block { height: x.height, time_ms: x.now },
        params: &projected,
        tdh: &x.lists,
        rosters: &NoRosters,
        meter: &Meter::unlimited(),
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let out = call(&mut overlay, &cx);
    if switched {
        // These probes may read a live asset. No check may depend on
        // whether the deletion walk has reached an old balance.
        assert!(!reads
            .keys()
            .iter()
            .any(|k| k.starts_with(&keys::family::BALANCE.to_be_bytes()) && k.ends_with(&x.cur())));
    }
    (out, overlay.into_diff())
}

fn refused(x: &Run, who: u8, code: u16, body: Value, want: Fail) {
    let (result, changes) = probe(x, who, true, |s, cx| fund::run(s, cx, code, &body));
    assert_eq!(result, Err(want));
    assert!(changes.is_empty());
    println!("ACCOUNT_REFUSAL|{code:04x}|{result:?}");
}

#[test]
fn listed_cash_burns_once_across_interruptions_including_reserved_refunds() {
    let (mut x, w, esc) = fixture();
    let cur = x.cur();
    let live = ids::asset_6529();
    let before = supply(&x.s, &cur);
    let keep = supply(&x.s, &live);
    let draw = || S(vec![b(w), N(4), N(2), N(0)]);
    let refund = || claim(esc, 6, 0, 6 * COIN);
    // The pending draw and refund both pay on the unchanged clock.
    let mut active = Run::new();
    active.s = x.s.fork();
    active.height = x.height;
    active.now = x.now;
    active.pay(3, 0x1882, draw());
    active.pay(6, 0x188a, refund());
    assert_eq!(custody(&active, w, 4), 2 * COIN + 1);
    assert_eq!(custody(&active, esc, 1), 0);
    assert_eq!(supply(&active.s, &cur), before);
    let mut expected = x.s.fork();
    let rows = [(w, 4, 5 * COIN + 1), (w, 2, 0), (w, 7, 0), (w, 1, 2 * COIN), (esc, 1, 6 * COIN), (esc, 2, 0)];
    assert_eq!(count(&x.s), Ok(6));
    for (n, (work, index, amount)) in rows.into_iter().enumerate() {
        let id = holder(&work, index);
        assert_eq!(listed(&x.s, n as u64), Ok(id));
        assert_eq!(custody(&x, work, index), amount);
        let key = keys::balance(HolderKind::Escrow, &id, &cur);
        assert_eq!(records::exists(&x.s, &key).unwrap(), amount != 0);
        if amount != 0 {
            expected.delete(&key).unwrap();
        }
    }
    let total = 13 * COIN + 1;
    typed::put(&mut expected, &keys::asset(&cur), &Asset { burned: before.burned + total, ..before.clone() }).unwrap();
    assert!(chunk(&x.s, 0, u64::MAX, 10).unwrap().is_none());
    begin(&mut x.s, (x.now / DAY) as u32);
    refused(&x, 3, 0x1882, draw(), Fail::field(0x3411, 1));
    refused(&x, 6, 0x188a, refund(), Fail::field(0x3882, 2));
    refused(&x, 3, 0x1889, settle(esc, 3), Fail::field(0x3882, 2));
    let mut all = x.s.fork();
    let whole = chunk(&all, 0, u64::MAX, 10).unwrap().unwrap();
    assert_eq!((whole.next, whole.burned, whole.work), (6, total, 9_000));
    all.apply(&whole.changes).unwrap();
    assert_eq!(all.roots(), expected.roots());

    apply(&mut x, 0, 0, 3, 1, 5 * COIN + 1);
    apply(&mut x, 1, UNIT + 1, 5, 3, 0);
    let hold = x.s.roots();
    let interrupted = chunk(&x.s, 3, u64::MAX, 1).unwrap().unwrap();
    drop(interrupted);
    assert_eq!(x.s.roots(), hold);
    apply(&mut x, 3, u64::MAX, 1, 4, 2 * COIN);
    refused(&x, 6, 0x188a, refund(), Fail::field(0x3882, 2));
    apply(&mut x, 4, UNIT, 2, 5, 6 * COIN);
    apply(&mut x, 5, UNIT, 2, 6, 0);
    assert!(!switch::under_way(&x.s).unwrap());
    assert_eq!(x.s.entries().unwrap(), expected.entries().unwrap());
    assert_eq!(x.s.roots(), all.roots());
    assert_eq!(supply(&x.s, &live), keep);
    assert_eq!(supply(&x.s, &cur).burned - before.burned, total);
    assert_eq!(money::balance(&x.s, HolderKind::Escrow, &holder(&esc, 1), &live).unwrap(), 7 * COIN);
    refused(&x, 3, 0x1882, draw(), Fail::field(0x3411, 1));
    refused(&x, 6, 0x188a, refund(), Fail::field(0x3882, 2));
    refused(&x, 3, 0x1889, settle(esc, 3), Fail::field(0x3882, 2));
    refused(&x, 3, 0x1889, settle(esc, 2), Fail::field(0x3411, 1));
    refused(&x, 6, 0x188a, claim(esc, 6, 1, 0), Fail::field(0x3411, 1));
    refused(&x, 6, 0x188c, S(vec![b(w), N(4), N(1), N(1)]), Fail::field(0x3411, 1));
    println!("ACCOUNT_BURN|6|3|{total}|9000|{}", hex(&x.s.roots().0));
}

#[test]
fn no_partial_burn_for_an_incomplete_list_or_a_wrong_asset() {
    let mut x = Run::new();
    let day = (x.now / DAY) as u32;
    begin(&mut x.s, day);
    assert_eq!(chunk(&x.s, 0, UNIT, 1), Ok(None));
    let w = declaration(&mut x);
    let cur = x.cur();
    for i in [1, 2] {
        x.pay(1, 0x1880, vault(w, cur, i, 8));
    }
    edition(&mut x, w, 0);
    x.pay(2, 0x1881, amount(w, 1, cur, COIN));
    typed::put(
        &mut x.s,
        &keys::asset(&cur),
        &Asset {
            kind: 1,
            decimals: 18,
            cap: chain_econ::SUPPLY_CAP,
            issued: 20 * BAL,
            symbol: "$fake6529".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let initial = supply(&x.s, &cur);
    begin(&mut x.s, day);
    assert!(chunk(&x.s, 0, UNIT, 0).is_err());
    let run = |s: &State| chunk(s, 0, u64::MAX, 2);
    let mut missing = x.s.fork();
    missing.delete(&list(1)).unwrap();
    let prior = missing.roots();
    assert!(run(&missing).is_err());
    assert_eq!(prior, missing.roots());
    assert_eq!(supply(&missing, &cur), initial);
    let mut invalid = x.s.fork();
    let mut row = invalid.get(&list(1)).unwrap().unwrap();
    row.pop();
    invalid.set(&list(1), row).unwrap();
    assert!(run(&invalid).is_err());
    let mut changed = x.s.fork();
    changed.delete(&count_key()).unwrap();
    assert!(run(&changed).is_err());
    let mut wrong = x.s.fork();
    let mut marker = switch::cursor(&wrong).unwrap().unwrap();
    marker.retired = ids::asset_6529();
    typed::put(&mut wrong, &keys::currency_switch(), &CurrencySwitch::from(marker)).unwrap();
    assert!(run(&wrong).is_err());
    assert_eq!(run(&x.s).unwrap().unwrap().burned, COIN);
}
