//! NF5.9 and NF9. A switch retires the original currency of a class,
//! including amounts that have no holder yet. It never converts them.
use super::*;
use crate::fund::{numbered_run, replay_walk, switch_change};
use chain_exec::{
    consensus::{self, Cx8},
    handlers::market::class_id,
    switch,
    typed::Asset,
};
use chain_state::state::Overlay;

const KEY: [u8; 2] = [0x1c, 5];
const COIN: u128 = 1_000_000_000_000_000_000;

fn marker(next: u64, end: u64) -> Vec<u8> {
    [&[0x1c, 5, 0, 1][..], &next.to_be_bytes(), &end.to_be_bytes()].concat()
}

fn supply(s: &State, asset: &B32) -> Asset {
    typed::get(s, &keys::asset(asset)).unwrap()
}

fn retired(prepare: impl FnOnce(&mut Run)) -> (Run, Params) {
    let (clock, slot, p) = switch_change();
    let mut x = numbered_run(&clock, slot, 10);
    let old = x.cur();
    let original = supply(&x.s, &old);
    prepare(&mut x);
    let paid = money::balance(&x.s, HolderKind::System, &fees::fee_pool(), &old).unwrap();
    assert_eq!(paid, x.paid.iter().sum::<u128>() + x.person_paid.iter().sum::<u128>());
    assert_eq!(x.s.get(&KEY).unwrap(), None);
    let cx = Cx8::bare(&clock, slot);
    assert_eq!(consensus::slot::switch_at(&mut x.s, &cx, slot - 1, x.height).unwrap(), None);
    let start = consensus::slot::switch_at(&mut x.s, &cx, slot, x.height).unwrap().unwrap();
    let prices = p.switch_work(p.is_linear()).unwrap();
    let base = chain_econ::switch::step_work_at(0, &prices);
    assert_eq!(start.work, base + prices.switch_jobs() + 3 * p.rules.prices().read());
    assert_eq!(start.burned, paid);
    assert_eq!(supply(&x.s, &old), Asset { burned: original.burned + paid, ..original });
    assert_eq!(supply(&x.s, &p.currency_asset).issued, 0);
    x.now = clock.slot_start_ms(slot).unwrap();
    x.height += 1;
    (x, p)
}

#[test]
fn interrupted_walk_with_a_discarded_draft_and_a_live_asset() {
    let live = [0xab; 32];
    let mut classes = [ZERO32; 3];
    let (mut x, p) = retired(|x| {
        classes = [2, 0, 4].map(|q| class_id(&funded_pot(x, q), 1));
        money::credit(&mut x.s, held_money::KIND, &classes[0], &live, 19).unwrap();
    });
    let old = x.cur();
    let before = supply(&x.s, &old);
    let fresh = supply(&x.s, &p.currency_asset);
    let cursor = switch::cursor(&x.s).unwrap();
    let (read, absent) = (p.rules.prices().read(), p.rules.prices().absent());
    let fixed = 2 * absent + 3 * read;
    let each = 3 * read + absent;
    assert_eq!(x.s.get(&KEY).unwrap(), Some(marker(0, 3)));
    let mut all = x.s.fork();
    let d = switch::deletion_in(&mut all, u64::MAX, &p).unwrap().unwrap();
    assert_eq!((d.work, d.burned, d.finished), (fixed + 3 * each, 6 * COIN, false));
    let mut total = 0;
    for (i, amount) in [2, 0, 4].into_iter().enumerate() {
        let next = i as u64 + 1;
        let marker = (next < 3).then(|| marker(next, 3));
        let budget = if i == 0 { 0 } else { fixed + each };
        let d = replay_walk(&mut x, &p, budget, &KEY, marker);
        assert_eq!((d.work, d.burned, d.finished), (fixed + each, amount * COIN, false));
        assert_eq!(held_money::held(&x.s, &classes[i], &old).unwrap(), 0);
        total += d.burned;
        assert_eq!(supply(&x.s, &old), Asset { burned: before.burned + total, ..before.clone() });
        assert_eq!(supply(&x.s, &p.currency_asset), fresh);
        assert_eq!(switch::cursor(&x.s).unwrap(), cursor);
    }
    assert_eq!(x.s.roots(), all.roots());
    assert_eq!(held_money::held(&x.s, &classes[0], &live).unwrap(), 19);
    for (i, id) in classes.iter().enumerate() {
        let k = keys::KeyBuilder::new(0x1751).u64(i as u64).build();
        assert_eq!(x.s.get(&k).unwrap().unwrap(), [&[0x17, 0x51, 0, 1][..], id].concat());
        let k = keys::KeyBuilder::new(0x1750).b32(id).build();
        assert_eq!(x.s.get(&k).unwrap().is_some(), i != 1);
    }
    let resumed = switch::deletion_in(&mut x.s, 0, &p).unwrap().unwrap();
    assert!(!resumed.units.is_empty());
}

#[test]
fn an_owner_burn_advances_the_checkpoint_on_either_side_of_the_walk_without_spending_retired_money() {
    let mut works = [ZERO32; 2];
    let (mut x, p) = retired(|x| {
        works = [2, 4].map(|q| funded_pot(x, q));
    });
    let old = x.cur();
    let issued = supply(&x.s, &old);
    let owner = addr(3);
    let cash = |x: &Run| money::balance(&x.s, HolderKind::Address, &owner, &old).unwrap();
    let balance = cash(&x);
    // Pay for the two post-switch requests in the new asset. Give the
    // synthetic wallet an equal amount of issued supply and spendable funds.
    x.p = p.clone();
    x.paid.fill(0);
    x.person_paid.fill(0);
    let current = x.cur();
    let new = Asset { issued: BAL, ..supply(&x.s, &current) };
    typed::put(&mut x.s, &keys::asset(&current), &new).unwrap();
    money::credit(&mut x.s, HolderKind::Address, &owner, &current, BAL).unwrap();
    for (i, work) in works.into_iter().enumerate() {
        if i == 1 {
            let d = replay_walk(&mut x, &p, u64::MAX, &KEY, None);
            assert_eq!(d.burned, 6 * COIN);
        }
        assert_eq!(x.holding(work, 3).quantity, 2);
        assert_eq!(x.holding(work, 3).patron_checkpoint, 0);
        let burn = Op::NftBurn(NftBurn { work_id: work, class_index: 1, serial: 1, quantity: 1 });
        x.request(3, ZERO32, (burn.code(), 1), burn.to_value(), 0);
        let class: NftClass = typed::get(&x.s, &keys::nft_class(&work, 1)).unwrap();
        let h = x.holding(work, 3);
        assert!(class.patron_index > 0);
        assert_eq!((class.burned, h.quantity, h.patron_checkpoint), (1, 1, class.patron_index));
        assert_eq!(cash(&x), balance);
        assert_eq!(x.cash(3), BAL);
        assert_eq!(supply(&x.s, &current), new);
        let old_amount = held_money::held(&x.s, &class_id(&work, 1), &old).unwrap();
        assert_eq!(old_amount, if i == 0 { 2 * COIN } else { 0 });
    }
    assert!(x.paid[3] > 0);
    assert_eq!(supply(&x.s, &old).burned, issued.burned + 6 * COIN);
}

#[test]
fn a_dated_pot_loses_pending_amounts_but_keeps_its_fold_history() {
    let mut work = ZERO32;
    let (mut x, p) = retired(|x| {
        work = crate::classes::dated_issue(x);
        crate::classes::schedule(x, work, 1, 2 * COIN);
        x.now += 3000;
        x.pay(1, 0x1451, S(vec![L(vec![S(vec![b(work), N(1)])])]));
        crate::classes::schedule(x, work, 2, 6 * COIN);
    });
    let id = class_id(&work, 1);
    let dates = keys::KeyBuilder::new(0x1b47).b32(&id).build();
    let row = x.s.get(&dates).unwrap().unwrap();
    assert_eq!(row.len(), 36);
    assert_eq!(&row[16..32], &(6 * COIN).to_be_bytes());
    assert_eq!(&row[32..], &1u32.to_be_bytes());
    let before = x.cash(1);
    let supply_before = supply(&x.s, &x.cur());
    let account = replay_walk(&mut x, &p, u64::MAX, &[0x1c, 3], None);
    assert_eq!(account.burned, 0);
    assert_eq!(x.s.get(&KEY).unwrap(), Some(marker(0, 1)));
    assert_eq!(x.s.get(&dates).unwrap().unwrap(), row);
    let mut corrupt = Overlay::new(&x.s);
    corrupt.set(&dates, row[..35].to_vec()).unwrap();
    assert!(switch::deletion_in(&mut corrupt, u64::MAX, &p).is_err());
    assert_eq!(corrupt.get(&KEY).unwrap(), Some(marker(0, 1)));
    assert_eq!(held_money::held(&corrupt, &id, &x.cur()).unwrap(), 6 * COIN);
    let d = replay_walk(&mut x, &p, u64::MAX, &KEY, None);
    assert_eq!(d.work, 2 * p.rules.prices().absent() + 7 * p.rules.prices().read());
    assert_eq!((d.burned, d.finished), (6 * COIN, false));
    assert_eq!(x.s.get(&dates).unwrap().unwrap(), [0x1b, 0x47, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(supply(&x.s, &x.cur()).burned, supply_before.burned + 6 * COIN);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!(x.cash(1), before);
}

#[test]
fn a_collective_receipt_keeps_its_burn_rule_when_its_mint_form_closes() {
    use chain_exec::typed::{Receipt, Unit};
    use chain_tx::codes::{Reject, UNKNOWN_OP, WORK_RETIRED};
    for numbered in [false, true] {
        let mut pending = None;
        let (mut x, p) = retired(|run| pending = Some(crate::classes::pending_collective(run, numbered)));
        let (work, refused, expired) = pending.unwrap();
        let old = x.cur();
        let pot = class_id(&work, 1);
        let dates = keys::KeyBuilder::new(0x1b47).b32(&pot).build();
        let prior = x.s.get(&dates).unwrap().unwrap();
        let r: Receipt = typed::get(&x.s, &keys::receipt(&expired)).unwrap();
        assert_eq!(r.origin, Receipt::MINT_AUTH);
        assert!(r.expires_ms > x.now);
        let mut unversioned = x.s.fork();
        assert!(chain_exec::handlers::nft::receipt_end(&mut unversioned, &expired, r.expires_ms).is_err());
        assert_eq!(unversioned.roots(), x.s.roots());
        assert!(p.rules.runs(0x1408, 2) && !p.rules.accepts_op(0x1408, 2));
        assert!(p.rules.runs(0x1451, 1) && !p.rules.accepts_op(0x1451, 1));
        assert!(p.rules.accepts_op(0x1414, 1));
        x.p = p.clone();
        x.paid.fill(0);
        x.person_paid.fill(0);
        let current = x.cur();
        let new = Asset { issued: BAL, ..supply(&x.s, &current) };
        typed::put(&mut x.s, &keys::asset(&current), &new).unwrap();
        money::credit(&mut x.s, HolderKind::Address, &addr(11), &current, BAL).unwrap();
        let class = |x: &Run| typed::get::<NftClass, _>(&x.s, &keys::nft_class(&work, 1)).unwrap();
        let claim = S(vec![L(vec![S(vec![b(work), N(1)])])]);
        x.uncharged(11, ZERO32, (0x1451, 1), claim, Reject::new(UNKNOWN_OP));
        x.request(11, ZERO32, (0x1413, 1), S(vec![b(refused), N(0)]), WORK_RETIRED);
        assert_eq!(class(&x).pending_qty, 2);
        x.request(11, ZERO32, (0x1414, 1), S(vec![L(vec![b(refused)])]), 0);
        assert_eq!((class(&x).burned, class(&x).pending_qty), (1, 1));
        assert_eq!(x.s.get(&keys::receipt(&refused)).unwrap(), None);
        assert_eq!(x.s.get(&dates).unwrap().unwrap(), prior);
        assert_eq!(held_money::held(&x.s, &pot, &old).unwrap(), 6 * COIN);
        let accounts = replay_walk(&mut x, &p, u64::MAX, &[0x1c, 3], None);
        assert_eq!(accounts.burned, 0);
        let pots = replay_walk(&mut x, &p, u64::MAX, &KEY, None);
        assert_eq!(pots.burned, 6 * COIN);
        assert_eq!(x.s.get(&dates).unwrap().unwrap(), [0x1b, 0x47, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let after = supply(&x.s, &old);
        let end = (r.expires_ms / DAY + 1) * DAY;
        x.queue(end - 1);
        assert_eq!(class(&x).pending_qty, 1);
        assert!(x.queue(end).work >= chain_tx::work::nft::receipt_end(p.prices()));
        assert_eq!(x.s.get(&keys::receipt(&expired)).unwrap(), None);
        let c = class(&x);
        assert_eq!((c.minted, c.pending_qty, c.burned, c.patron_index), (3, 0, 2, 0));
        assert_eq!(x.holding(work, 6).quantity, 0);
        assert_eq!(x.holding(work, 7).quantity, 1);
        assert_eq!(x.holding(work, 11).quantity, 0);
        assert_eq!(x.holding(work, 12).quantity, 0);
        if numbered {
            for serial in [2, 3] {
                let unit = x.unit(work, serial);
                assert_eq!((unit.status, unit.holder, unit.lock_ref), (Unit::BURNED, ZERO32, ZERO32));
            }
        }
        assert_eq!(x.cash(11), BAL);
        assert!(x.paid[11] > 0);
        assert_eq!(supply(&x.s, &current), new);
        assert_eq!(supply(&x.s, &old), after);
        assert_eq!(held_money::held(&x.s, &pot, &old).unwrap(), 0);
    }
}
