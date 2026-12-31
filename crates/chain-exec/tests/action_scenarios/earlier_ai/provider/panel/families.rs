//! Ordinary audit and commitment records under the registered currency.
use super::*;
use chain_tx::hash::Abi;

fn key(family: u16, asset: &B32, id: &B32) -> Vec<u8> {
    [&family.to_be_bytes()[..], asset, id].concat()
}
fn link(family: u16, id: &B32) -> Vec<u8> {
    [&[0x12, 0x18][..], &family.to_be_bytes(), id].concat()
}
fn position() -> B32 {
    ids::derived_id(&addr(SELLER), 2, 0x120d)
}

pub(super) fn registered(x: &Run, before: &State, model: &B32, commit: &B32, audit: &B32, directory: &[u8]) {
    let asset = x.cur();
    let pos = position();
    let row = x.s.get(&key(0x120d, &asset, &pos)).unwrap().unwrap();
    let mut expected = [&[0x12, 0x0d, 0, 1][..], commit, &addr(SELLER), &person(SELLER), model].concat();
    expected.extend(2u16.to_be_bytes());
    expected.push(1);
    expected.extend(x.now.to_be_bytes());
    expected.extend(directory);
    assert_eq!(row, expected);
    assert_eq!(row.len(), 143 + directory.len());
    let reverse = x.s.get(&key(0x1c26, &asset, commit)).unwrap().unwrap();
    assert_eq!(reverse, [&[0x1c, 0x26, 0, 1][..], &pos].concat());
    assert_eq!(reverse.len(), 36);
    let round = x.s.get(&key(0x1207, &asset, audit)).unwrap().unwrap();
    let mut expected = [&[0x12, 7, 0, 1][..], commit, &ZERO32, &[1, 0, 0, 0]].concat();
    expected.extend(x.now.to_be_bytes());
    expected.extend((x.now + 2 * DAY).to_be_bytes());
    assert_eq!(round, expected);
    assert_eq!(round.len(), 88);
    let mut diff = chain_state::state::Diff::new();
    for (family, id) in [(0x120d, &pos), (0x1207, audit), (0x1c26, commit)] {
        assert_eq!(key(family, &asset, id).len(), 66);
        assert_eq!(x.s.get(&link(family, id)).unwrap().unwrap().len(), 38);
        for k in [key(family, &asset, id), link(family, id)] {
            assert!(before.get(&k).unwrap().is_none());
            diff.insert(k.clone(), x.s.get(&k).unwrap());
        }
    }
    // Three new objects and their retirement links. Changes to existing
    // bond records, balances and queue items are billed separately.
    let expected = match directory.len() {
        36 => 309,
        37 => 310,
        _ => panic!("unexpected CID length"),
    };
    assert_eq!(chain_exec::work::new_state_bytes(before, &diff).unwrap(), expected + 166 + 218 + 3 * 138);
    for (family, id) in
        [(0x1c24, commit), (0x1c25, audit), (0x1c26, &pos), (0xe144, commit), (0xe145, audit), (0x120d, commit)]
    {
        assert!(x.s.get(&key(family, &asset, id)).unwrap().is_none());
    }
}

pub(super) fn status(x: &Run, commit: B32, audit: B32, status: u8) {
    let row = x.s.get(&key(0x120d, &x.cur(), &position())).unwrap().unwrap();
    assert_eq!(&row[4..36], &commit);
    assert_eq!(row[134], status);
    let reverse = x.s.get(&key(0x1c26, &x.cur(), &commit)).unwrap().unwrap();
    assert_eq!(reverse[4..], position());
    assert!(x.s.get(&key(0x1207, &x.cur(), &audit)).unwrap().is_none());
}

fn branch(x: &Run) -> Run {
    assert!(x.electors.is_none());
    Run {
        p: x.p.clone(),
        s: x.s.fork(),
        electors: None,
        lists: x.lists.clone(),
        now: x.now,
        height: x.height,
        paid: x.paid,
        person_paid: x.person_paid,
        last_detail: x.last_detail,
    }
}

// The 35 auditors in this opening have no TDH. Take the fallback order,
// dropping every previous member. A split 4 to 1 has five signatures
// but neither side has the five votes required for a result.
pub(super) fn retry(original: &Run, commit: B32, audit: B32, success: u8) {
    let mut x = branch(original);
    let mut previous = Vec::<B32>::new();
    let name = key(0x1207, &x.cur(), &audit);
    for round in 1..=success {
        let start = x.now;
        let before = x.s.get(&name).unwrap().unwrap();
        assert_eq!(before.len(), 88 + 32 * previous.len());
        assert_eq!(&before[68..72], &[round, 0, 0, 0]);
        assert_eq!(&before[72..80], &start.to_be_bytes());
        assert_eq!(before[88..], previous.concat());
        let mix = [42; 32];
        let epoch = x.p.epochs.epoch_at(start) + 2;
        chain_state::randao::block_end(&mut x.s, epoch, &mix, epoch).unwrap();
        let mut members = vec![];
        for i in 0..448 {
            let hash = Abi::tagged("6529.AI.Panel.v1").bytes32(&mix).bytes32(&audit).uint(round.into()).uint(i).hash();
            let pos = hash.into_iter().fold(0usize, |r, byte| (r * 256 + usize::from(byte)) % 35);
            let p = person(6 + pos as u8);
            if !previous.contains(&p) && !members.contains(&p) {
                members.push(p)
            }
            if members.len() == 7 {
                break;
            }
        }
        assert_eq!(members.len(), 7);
        let mut votes = Vec::new();
        let mut sigs = Vec::new();
        for (i, p) in members[..5].iter().enumerate() {
            let vote = if round < success && i == 4 { 5 } else { 4 };
            let hash = chain_exec::handlers::ai_audit::verdict_digest(
                &x.p.rules.network_id,
                &audit,
                round,
                vote,
                &commit,
                start,
            );
            votes.push(N(vote.into()));
            sigs.push(Value::Bytes(SessionKey::from_seed(p).sign(&hash).to_vec()));
        }
        let ballot = S(vec![L(vec![S(vec![b(audit), N(round.into()), L(votes), N(31), L(sigs)])])]);
        x.now = start + DAY;
        previous.extend(members);
        if round == success {
            x.pay(SELLER, ai_audit::VERDICT, ballot);
            let approved = x.s.get(&name).unwrap().unwrap();
            assert_eq!(approved.len(), 88 + 32 * previous.len());
            assert_eq!(approved[69], 4);
            assert_eq!(approved[88..], previous.concat());
            assert_eq!(x.queue(start + 5 * DAY).ran.len(), 2);
        } else {
            x.attempt(SELLER, ai_audit::VERDICT, ballot, 0x3046);
            assert_eq!(x.s.get(&name).unwrap().unwrap(), before);
            let lists = x.lists.clone();
            let next = x.system(start + 3 * DAY, |s, env| {
                chain_exec::items::run_queue(s, &Env { tdh: &lists, ..*env }, 64, 50_000_000).unwrap()
            });
            assert_eq!(next.ran.len(), 1);
        }
    }
    status(&x, commit, audit, 2);
    assert_eq!(bond(&x).commitments, [commit]);
    assert_eq!(bond(&x).open_audits, 0);
    assert_eq!(x.principal_cash(SELLER), BAL - 1);
    assert_eq!(pool(&x), 1);
}

fn validate_link(x: &Run, at: u64, audit: B32, asset: B32) {
    use chain_exec::items::{run_item_at, ItemCosts};
    use chain_state::{queue::Item, StateWrite};
    let env = Env {
        params: &x.p,
        block: Block { height: x.height, time_ms: at + DAY },
        tdh: &x.lists,
        entry_ordinal: &EntryOrdinal::new(),
    };
    let it = Item { kind: 0x0f39, due_time: at + DAY, object_ref: audit, data: [&[1][..], &asset].concat() };
    assert_eq!(ItemCosts::of(&x.p).cost(&it), 500_000);
    let mut s = x.s.fork();
    let before = s.roots();
    run_item_at(&mut s, &it, &env).unwrap();
    assert_eq!(s.roots(), before);
    // Queue dispatch skips a future item. The handler itself only
    // accepts items at or after the due time.
    let future = Item { due_time: at + DAY + 1, ..it.clone() };
    run_item_at(&mut s, &future, &env).unwrap();
    assert!(chain_exec::handlers::ai_audit::run_item(&mut s, &future, &env).is_err());
    assert_eq!(s.roots(), before);
    for bad in [
        Item { data: [&[1][..], &x.cur()].concat(), ..it.clone() },
        Item { data: [&[7][..], &asset].concat(), ..it.clone() },
    ] {
        assert!(run_item_at(&mut s, &bad, &env).is_err());
        assert_eq!(s.roots(), before);
    }
    for k in [keys::currency_switch(), vec![0x12, 0x17], link(0x1207, &audit)] {
        let mut s = x.s.fork();
        s.delete(&k).unwrap();
        let before = s.roots();
        assert!(run_item_at(&mut s, &it, &env).is_err());
        assert_eq!(s.roots(), before);
    }
}

fn drain(x: &mut Run, at: u64, marker: &[u8]) {
    // The old exit is due at midnight on day 14. The expiry queue
    // advances once its entire UTC bucket has ended.
    let rounds = x.queue(at + 15 * DAY);
    assert_eq!((rounds.ran.len(), rounds.work), (2, 1_000_000));
    let due = at + 399 * DAY;
    let end = due + DAY;
    assert!(x.queue(end - 1).ran.is_empty());
    let row = x.s.get(marker).unwrap().unwrap();
    assert_eq!(row, [&[0x12, 0x0a, 0, 1][..], &addr(SELLER), &due.to_be_bytes()].concat());
    let last = x.queue(end);
    assert_eq!((last.ran.len(), last.work), (1, 500_000));
    assert_eq!(x.s.get(marker).unwrap().unwrap(), [0x12, 0x0a, 0, 1]);
    assert!(x.queue(end).ran.is_empty());
}

#[test]
fn a_switch_retires_the_open_panel_and_exit_once_and_keeps_the_spent_fault() {
    use crate::fund::{numbered_run, replay_walk, switch_change};
    use chain_exec::consensus::{self, Cx8};
    let (clock, slot, p) = switch_change();
    let at = clock.slot_start_ms(slot).unwrap();
    let mut x = numbered_run(&clock, slot, 40);
    let old = x.cur();
    let signer = market_for(&mut x, ao::class::PROVED);
    payment(&mut x, SELLER, 0x1006, vec![N(2 * COIN)], 0);
    let item = candidate();
    let model = models::model_id(&item).unwrap();
    address(&mut x, SELLER, &Op::ModelRegister(Box::new(item)), 0);
    x.now = at - DAY;
    enroll(&mut x, model);
    let commit = [91; 32];
    let audit = ids::derived_id(&commit, 2, 0x1207);
    let directory = [&[1, 0x81, 1, 0x12, 32][..], &[9; 32]].concat();
    let before = x.s.fork();
    x.pay(SELLER, ai_audit::REGISTER, S(vec![b(model), N(2), b(commit), Value::Bytes(directory.clone())]));
    registered(&x, &before, &model, &commit, &audit, &directory);
    x.pay(6, ai_audit::UPDATE, S(vec![L(vec![]), N(1)]));
    let (id, proof) = fault(x.p.rules.network_id, &signer, T / HOUR + 2, 1, 2);
    x.pay(1, actions::FAULT, proof);
    let marker = [&[0x12, 0x0a][..], &id].concat();
    assert_eq!(bond(&x).bond, COIN);
    assert_eq!(pool(&x), COIN / 2);
    assert_eq!(x.principal_cash(1), BAL + COIN / 2);
    let cx = Cx8::bare(&clock, slot);
    consensus::slot::switch_at(&mut x.s, &cx, slot, x.height).unwrap().unwrap();
    x.p = p.clone();
    x.height += 1;
    validate_link(&x, at, audit, old);
    let mut roots = Vec::new();
    for queue_first in [true, false] {
        let mut run = branch(&x);
        if queue_first {
            drain(&mut run, at, &marker);
        }
        let rows = [(0x1207, audit), (0x120d, position()), (0x1c26, commit), (0x1c20, person(6))];
        for (kind, id) in rows {
            assert!(run.s.get(&key(kind, &old, &id)).unwrap().is_some());
            assert!(run.s.get(&link(kind, &id)).unwrap().is_some());
        }
        let step = replay_walk(&mut run, &p, u64::MAX, &[0x12, 0x17], None);
        assert_eq!(step.burned, COIN + COIN / 2 + 35 * 5 + 11);
        if !queue_first {
            drain(&mut run, at, &marker);
        }
        for (kind, id) in rows {
            assert!(run.s.get(&key(kind, &old, &id)).unwrap().is_none());
            assert!(run.s.get(&link(kind, &id)).unwrap().is_none());
        }
        for i in [1, 6, SELLER] {
            assert_eq!(money::balance(&run.s, HolderKind::Principal, &person(i), &run.cur()).unwrap(), 0);
        }
        roots.push(run.s.roots());
    }
    assert_eq!(roots[0], roots[1]);
}
