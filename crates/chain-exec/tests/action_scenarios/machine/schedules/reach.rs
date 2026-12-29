use super::*;
use crate::court::{declare, issue, numbered, pooled, recover, stop, take};
const REASON: B32 = [74; 32];

fn collection_work(x: &mut Run, freeze: bool) -> B32 {
    let mut fields =
        no::CollectionCreate { conservation_tier: no::tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() }
            .to_fields();
    fields.push(N(1));
    let tx = x.request(1, person(1), (0x1405, 2), S(fields), 0);
    let chain_tx::ops::Op::WorkCreate(mut d) = builders::work(addr(1)) else { unreachable!() };
    d.mutability = no::mutability::FROZEN;
    d.collection_id = ids::object_id(&tx, 0, ids::kind::COLLECTION);
    d.conservation_tier = no::tier::UNDECLARED;
    d.no_export = 1;
    let mut f = d.to_fields();
    let powers = [1, 2, 9, 10, 11].into_iter().filter(|k| freeze || !matches!(*k, 9 | 10));
    f[11] = L(powers.map(|k| S(vec![N(k), N(if k == 11 { 7 } else { 2 }), N(0), N(0)])).collect());
    let court = PartyIn { kind: 1, reference: person(2), ..Default::default() };
    f.extend([N(8), N(0x3fff), L(vec![S(court.to_fields())])]);
    let tx = x.request(1, person(1), (0x1407, 2), S(f), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    for numbering in [no::numbering::NONE, no::numbering::AT_MINT] {
        let cl = no::ClassAdd {
            work_id: w,
            role: no::role::EDITION,
            variation: no::variation::IDENTICAL,
            numbering,
            supply_rule: no::supply::FIXED,
            cap: 50,
            binding: no::binding::FREE,
            gift_rule: no::gift::FREE,
            ..Default::default()
        };
        x.pay(1, 0x1411, S(cl.to_fields()));
    }
    w
}

fn scopes(w: B32, n: usize) -> Value {
    let mut v = on(w, declare(0, 0));
    let rows = record(&mut record(&mut v)[10]);
    let mut all = Vec::new();
    for p in rows.iter() {
        for class in 0..=2 {
            let mut p = p.clone();
            record(&mut p)[1] = N(class);
            all.push(p);
        }
    }
    // Power 11 must remain available for recovery, including
    // in the single-scope version of the work.
    *rows = if n == 1 { vec![all[6].clone()] } else { all[..n].to_vec() };
    v
}

fn opened(x: &mut Run, n: usize) -> B32 {
    let w = collection_work(x, n > 1);
    x.uncharged(1, person(1), (0x1840, 1), scopes(w, n + 1), bound(11));
    x.pay(1, 0x1840, scopes(w, n));
    let h = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    let accept = S(vec![b(w), b(builders::MANIFEST), N(2), N(no::floor::ALWAYS_RECORDED.into()), N(1), b(h)]);
    x.request(1, person(1), (0x1410, 2), accept, 0);
    x.request(1, person(1), (0x1408, 2), on(w, issue(1, 8)), 0);
    x.request(1, person(1), (0x1408, 2), on(w, issue(2, 16)), 0);
    w
}

fn overflow(x: &mut Run, w: B32) {
    let pair = || vec![numbered(1), numbered(2)];
    for (signer, code) in [(2, 0x1842), (1, 0x184a)] {
        x.uncharged(signer, person(signer), (code, 1), on(w, stop(1000, pair())), bound(4));
    }
    let kids = || L(vec![S(vec![N(2), N(2)]), S(vec![N(2), N(3)])]);
    let mut req = on(w, recover(numbered(1), 4));
    record(&mut req)[3] = kids();
    x.uncharged(2, person(2), (0x1844, 1), req, bound(4));
    let mut get = on(w, take(1, 1, vec![]));
    record(&mut get)[5] = kids();
    x.uncharged(4, person(4), (0x1845, 1), get, bound(6));
    let mut rev = S(vec![b(w), b(REASON), L(pair()), L(vec![]), L(vec![]), L(vec![]), N(0), empty()]);
    x.uncharged(1, person(1), (0x1849, 1), rev.clone(), bound(3));
    record(&mut rev)[2] = L(vec![numbered(1)]);
    record(&mut rev)[5] = L(vec![S(vec![N(0), N(3), b(person(5))]), S(vec![N(0), N(3), b(person(6))])]);
    x.uncharged(1, person(1), (0x1849, 1), rev, bound(6));
}

fn strip(x: &mut Run, w: B32, small: bool) {
    let grant = S(vec![b(w), N(1), N(0), N(3), N(2), N(0), N(1), b(person(5)), N((T + DAY).into()), N(3), N(0)]);
    x.request(3, person(3), (0x1440, 2), grant, 0);
    x.pay(2, 0x1844, on(w, recover(pooled(6), 4)));
    x.now += 100;
    let act = |n: u8| {
        let mut req = on(w, take(0, 6, vec![]));
        record(&mut req)[7] = L((5..5 + n).map(|i| S(vec![N(3), b(person(i))])).collect());
        req
    };
    if small {
        x.uncharged(4, person(4), (0x1845, 1), act(2), bound(8));
    } else {
        x.attempt(4, 0x1845, act(16), 0x1002);
    }
    assert_eq!(x.holding(w, 3).granted, 3);
    x.pay(4, 0x1845, act(1));
    assert_eq!((x.holding(w, 3).quantity, x.holding(w, 3).granted, x.holding(w, 4).quantity), (2, 0, 6));
}

#[test]
fn court_orders_obey_the_limits_but_release_keeps_its_full_width() {
    for (profile, n) in [(Profile::Launch, 8), (Profile::Restricted, 1)] {
        let mut x = Run::with_rules(10, rules(profile));
        let w = opened(&mut x, n);
        let small = n == 1;
        let targets = || (1..=16).map(numbered).collect();
        if small {
            overflow(&mut x, w);
            for serial in 1..=16 {
                x.pay(2, 0x1842, on(w, stop(1000, vec![numbered(serial)])));
            }
        } else {
            x.pay(2, 0x1842, on(w, stop(1000, targets())));
        }
        x.now += 100;
        let release = || S(vec![b(w), b(REASON), L(targets()), N(1), N(0), L(vec![]), empty()]);
        x.pay(2, 0x1843, release());
        x.attempt(2, 0x1843, release(), 0x384a);
        strip(&mut x, w, small);
        println!("NFT_REACH|{profile:?}|{n}|16|{}", x.holding(w, 4).quantity);
    }
}
