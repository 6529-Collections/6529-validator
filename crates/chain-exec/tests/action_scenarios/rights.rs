use super::*;
use chain_exec::{
    consensus::NoRosters,
    handlers::{
        nft_rights::{pot, vault},
        Cx,
    },
    meter::Meter,
    typed::{Covenant, Power},
    Signer,
};
use chain_tx::hash::{keccak256, tag, uint_word};

#[path = "rights/agreements.rs"]
mod agreements;

impl Run {
    fn draft(&mut self, classes: u8) -> Work {
        let w = Work {
            birth_currency: self.cur(),
            status: Work::DRAFT,
            creators: vec![person(1)],
            maker: person(1),
            no_export: 1,
            mutability: 1,
            class_count: classes,
            expires_ms: T + DAY,
            ..Default::default()
        };
        typed::put(&mut self.s, &keys::work(&W), &w).unwrap();
        w
    }
    // These are immutable class metadata, not a free-standing action. Use
    // the same declaration routines a draft would use before opening.
    fn declare(&mut self, c: u8, distribution: bool) {
        let h = TxHeader { principal: person(1), key_type: 1, key_id: addr(1), rule_version: 20, ..Default::default() };
        let cx = Cx {
            header: &h,
            tx_id: &[22; 32],
            signer: &Signer::Wallet { address: wallet(1).address() },
            block: &Block { height: self.height, time_ms: self.now },
            params: &self.p,
            tdh: &HeldLists::new(),
            rosters: &NoRosters,
            meter: &Meter::unlimited(),
            fee: None,
            entry_ordinal: &EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        if distribution {
            pot::declare(&mut self.s, &cx, W, c, ZERO32).unwrap()
        } else {
            vault::declare_vaultable(&mut self.s, &cx, W, c).unwrap()
        }
    }
    fn open(&mut self, mut w: Work) {
        w.status = Work::OPEN;
        typed::put(&mut self.s, &keys::work(&W), &w).unwrap();
    }
}

#[test]
fn distribution_is_funded_once_and_claimed_by_the_wallet() {
    let mut x = Run::new();
    let asset = [7; 32];
    x.create_lot(W, 1, 5);
    let w = x.draft(1);
    typed::put(
        &mut x.s,
        &keys::nft_class(&W, 1),
        &NftClass { numbering: 1, binding: 1, minted: 5, pay_asset: asset, ..Default::default() },
    )
    .unwrap();
    x.declare(1, true);
    x.open(w);
    money::credit(&mut x.s, HolderKind::Principal, &person(2), &asset, 3_000_000).unwrap();
    let give = |min| S(vec![b(W), N(1), b(asset), N(1_000_000), N(min), N(0)]);
    let collect = || S(vec![L(vec![S(vec![b(W), N(1)])])]);
    x.attempt(2, 0x1450, give(6), 0x1001);
    x.pay(2, 0x1450, give(5));
    x.pay(1, 0x1451, collect());
    x.attempt(1, 0x1451, collect(), 0x100c);
    assert_eq!(money::balance(&x.s, HolderKind::Principal, &person(2), &asset).unwrap(), 2_000_000);
    assert_eq!(money::balance(&x.s, HolderKind::Address, &addr(1), &asset).unwrap(), 1_000_000);
}

#[test]
fn slots_and_vault_share_the_existing_composition() {
    let mut x = Run::new();
    x.units(W, 1, 2, false);
    let w = x.draft(2);
    typed::put(
        &mut x.s,
        &keys::nft_class(&W, 2),
        &NftClass { numbering: 1, binding: 1, minted: 10, ..Default::default() },
    )
    .unwrap();
    typed::put(
        &mut x.s,
        &keys::holding(&W, 2, &addr(1)),
        &Holding { quantity: 10, locked: 1, avg_basis: 40, ..Default::default() },
    )
    .unwrap();
    typed::put(&mut x.s, &keys::owned(Owned::WORK, &W, &addr(1)), &Owned { quantity: 12, ..Default::default() })
        .unwrap();
    x.request(1, person(1), (0x144c, 1), S(vec![b(W), L(vec![S(vec![N(3), L(vec![S(vec![b(W), N(1)])])])]), N(0)]), 0);
    x.declare(1, false);
    x.declare(2, false);
    x.open(w);
    let equip = |slot| S(vec![b(W), N(1), N(1), N(slot), b(W), N(1), N(2)]);
    let pooled = |q| S(vec![b(W), N(1), N(1), N(3), b(W), N(2), N(0), N(q)]);
    x.attempt(1, 0x1449, equip(2), 0x3482);
    x.pay(1, 0x1449, equip(3));
    let hash = x.unit(W, 1).vault_hash;
    assert_ne!(hash, ZERO32);
    assert_eq!(x.unit(W, 2).holder, ZERO32);
    x.attempt(1, 0x1447, pooled(10), 0x3405);
    x.pay(1, 0x1447, pooled(6));
    assert_ne!(x.unit(W, 1).vault_hash, hash);
    x.now += 1;
    x.pay(1, 0x1448, pooled(3));
    x.attempt(1, 0x1448, pooled(4), 0x347f);
    x.pay(1, 0x1448, pooled(3));
    assert_eq!(x.unit(W, 1).vault_hash, hash);
    x.attempt(1, 0x144a, S(vec![b(W), N(1), N(1), N(2)]), 0x347f);
    assert_eq!(x.unit(W, 1).vault_hash, hash);
    x.pay(1, 0x144a, S(vec![b(W), N(1), N(1), N(3)]));
    assert_eq!(x.unit(W, 1).vault_hash, ZERO32);
    assert_eq!(x.unit(W, 2).holder, addr(1));
    let h: Holding = typed::get(&x.s, &keys::holding(&W, 2, &addr(1))).unwrap();
    assert_eq!((h.quantity, h.locked, h.avg_basis), (10, 1, 40));
    assert_eq!(typed::get::<Owned, _>(&x.s, &keys::owned(Owned::WORK, &W, &addr(1))).unwrap().quantity, 12);
}

fn approval_digest(rate: u16) -> B32 {
    let mut data = tag("6529.NftResaleApproval.v1").to_vec();
    data.extend(W);
    for n in [1, 1, 192, 288] {
        data.extend(uint_word(n))
    }
    for amount in [rate, 1000] {
        data.extend(uint_word(46));
        data.push(no::resale_base::PRICE);
        data.extend(amount.to_be_bytes());
        data.extend([0; 61]);
    }
    keccak256(&data)
}

#[test]
fn only_the_named_creators_can_approve_the_exact_change() {
    let mut x = Run::new();
    x.units(W, 1, 1, true);
    let w =
        Work { creators: vec![person(1), person(2)], class_count: 1, birth_currency: x.cur(), ..Default::default() };
    x.open(w);
    typed::put(
        &mut x.s,
        &keys::covenant(&W),
        &Covenant {
            delay_days: 2,
            powers: vec![Power {
                power: no::power::ROYALTY,
                holder: no::holder::CREATOR,
                rule: no::rule::PRIMARY,
                ..Default::default()
            }],
        },
    )
    .unwrap();
    let propose =
        |rate| S(vec![b(W), N(1), N(1), S(vec![N(no::resale_base::PRICE.into()), N(rate), N(0), N(0), N(0), N(0)])]);
    x.attempt(1, 0x1456, propose(1001), 0x343a);
    let id = ids::object_id(&x.pay(1, 0x1456, propose(500)), 0, 0x1754);
    let record = keys::KeyBuilder::new(0x1754).b32(&id).build();
    let slot = keys::KeyBuilder::new(0x1755).b32(&W).u8(1).u8(1).build();
    let opened = x.s.get(&record).unwrap().unwrap();
    assert_eq!((record.len(), opened.len(), slot.len()), (34, 185 + 2 * 32, 36));
    assert_eq!(&opened[..4], [0x17, 0x54, 0, 1]);
    assert_eq!(&opened[4..36], &W);
    assert_eq!(&opened[36..38], [1, 1]);
    assert_eq!(x.s.get(&slot).unwrap().unwrap(), [&[0x17, 0x55, 0, 1][..], &id].concat());
    assert!(x.s.get(&keys::KeyBuilder::new(0xe12b).b32(&id).build()).unwrap().is_none());
    assert!(x.s.get(&keys::KeyBuilder::new(0xe12c).b32(&W).u8(1).u8(1).build()).unwrap().is_none());
    let sign = |mode, rate| S(vec![b(id), N(mode), N(2), b(approval_digest(rate))]);
    x.attempt(3, 0x1457, sign(1, 500), 0x1004);
    x.attempt(2, 0x1457, sign(1, 501), 0x1001);
    assert_eq!(x.s.get(&record).unwrap().unwrap(), opened);
    x.pay(2, 0x1457, sign(1, 500));
    let c: NftClass = typed::get(&x.s, &keys::nft_class(&W, 1)).unwrap();
    assert_eq!((c.resale.rate_bps, c.next_resale.rate_bps, c.next_resale_ms), (1000, 500, T + 2 * DAY));
    assert_eq!((c.resale_act_by, c.resale_act_wallet), (person(2), addr(2)));
    x.attempt(2, 0x1457, sign(1, 500), 0x100c);
    x.now += 2 * DAY;
    x.pay(1, 0x1457, S(vec![b(id), N(3), N(0), z()]));
    assert!(x.s.get(&record).unwrap().is_none() && x.s.get(&slot).unwrap().is_none());
}

impl Run {
    fn terms(&self, bind: B32) -> Value {
        S(vec![
            b(W),
            N(1),
            N(1),
            b(self.cur()),
            N(1000),
            N(1100),
            N(1500),
            N((30 * DAY).into()),
            N((T + DAY).into()),
            N((10 * DAY).into()),
            N(2000),
            N(0),
            z(),
            b(bind),
        ])
    }
    fn offer(&mut self, bind: B32) -> B32 {
        ids::object_id(&self.pay(1, 0x1452, self.terms(bind)), 0, 0x1740)
    }
}

#[test]
fn first_chain_lien_checks_the_registered_hold_and_ignores_preview_records() {
    use chain_state::state::StateWrite;

    let mut x = crate::machine::calendar::first_chain_at_t();
    let root = x.units(W, 1, 1, true);
    let bind = chain_exec::handlers::market::unit_bind(&root, 1, 1, &x.unit(W, 1));
    let next = |x: &Run| {
        let tx = x.signed_request(1, person(1), (0x1452, 1), x.terms(bind));
        ids::object_id(&tx.tx_id().unwrap(), 0, 0x1740)
    };
    let taken = keys::unit_hold(&next(&x));
    let occupied = vec![0x17, 0x40, 0, 1];
    x.s.set(&taken, occupied.clone()).unwrap();
    x.attempt(1, 0x1452, x.terms(bind), 0x1003);
    assert_eq!(x.s.get(&taken).unwrap().unwrap(), occupied);
    assert_eq!(x.unit(W, 1).flags, 0);

    let id = next(&x);
    let old_hold = keys::KeyBuilder::new(0xe120).b32(&id).build();
    let old_book = keys::KeyBuilder::new(0xe121).b32(&W).u8(1).u64(1).build();
    x.s.set(&old_hold, vec![0xe1, 0x20, 0, 1]).unwrap();
    x.s.set(&old_book, vec![0xe1, 0x21, 0, 1]).unwrap();
    assert_eq!(x.offer(bind), id);
    assert!(x.s.get(&keys::unit_hold(&id)).unwrap().is_some());
    x.pay(1, 0x1455, S(vec![b(id), N(1)]));
    assert!(x.s.get(&keys::unit_hold(&id)).unwrap().is_none());
    assert_eq!(x.s.get(&old_hold).unwrap().unwrap(), [0xe1, 0x20, 0, 1]);
    assert_eq!(x.s.get(&old_book).unwrap().unwrap(), [0xe1, 0x21, 0, 1]);
}

#[test]
fn loan_release_then_funding_with_existing_unit() {
    let mut x = Run::new();
    let root = x.units(W, 1, 1, true);
    let bind = chain_exec::handlers::market::unit_bind(&root, 1, 1, &x.unit(W, 1));
    x.attempt(1, 0x1452, x.terms([81; 32]), chain_tx::codes::STALE_VERSION);
    assert_eq!(x.unit(W, 1).flags, 0);
    let first = x.offer(bind);
    let release = |id| S(vec![b(id), N(1)]);
    x.pay(1, 0x1455, release(first));
    assert_eq!(x.unit(W, 1).flags, 0);
    let id = x.offer(bind);
    let fund = |limit| S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind), N(limit)]);
    x.attempt(2, 0x1453, fund(99), 0x349a);
    x.pay(2, 0x1453, fund(100));
    x.attempt(1, 0x1455, release(id), 0x3497);
    let settle = |mode, amount| S(vec![b(id), N(mode), N(amount), N(0)]);
    x.now += 29 * DAY;
    x.attempt(2, 0x1454, settle(3, 0), 0x3497);
    x.pay(1, 0x1454, settle(2, 1100));
    assert_eq!(x.unit(W, 1).holder, addr(1));
    assert_eq!(x.unit(W, 1).flags, 0);
    assert_eq!(x.principal_cash(1), BAL - 1100);
    assert_eq!(x.principal_cash(2), BAL - 1000);
    assert_eq!(x.cash(1), BAL);
    assert_eq!(x.cash(2), BAL);
    let principal = x.claim(id, 3, 0, 1);
    let repayment = x.claim(id, 5, 1, 2);
    let replace = |body: &Value, i: usize, val: Value| {
        let mut f = body.as_struct().unwrap().to_vec();
        f[i] = val;
        S(f)
    };
    x.attempt(1, 0x145b, replace(&principal, 7, b(addr(3))), 0x1004);
    x.attempt(1, 0x145b, replace(&principal, 3, b([89; 32])), 0x1001);
    x.attempt(1, 0x145b, replace(&principal, 8, N(1)), 0x1001);
    x.attempt(3, 0x145b, replace(&principal, 5, b(person(3))), 0x1004);
    x.pay(2, 0x145b, repayment.clone());
    x.attempt(2, 0x145b, repayment, 0x100c);
    x.pay(1, 0x145b, principal.clone());
    x.attempt(1, 0x145b, principal, 0x100c);
    assert_eq!(x.cash(1), BAL + 1000);
    assert_eq!(x.cash(2), BAL + 1100);
    assert_eq!(x.reserve(id, 3, 0), 0);
    assert_eq!(x.reserve(id, 5, 1), 0);
    assert_eq!(x.receipt(id, 5, 1, true).len(), 104);
    assert_eq!(x.receipt(id, 5, 1, false).len(), 668);
}

fn pending(id: B32, role: u8, round: u32) -> B32 {
    let mut v = b"6529.Loan.Pending".to_vec();
    v.extend(actions::NET);
    v.extend(id);
    v.extend(round.to_be_bytes());
    v.push(role);
    keccak256(&v)
}
fn digest(data: &[u8]) -> B32 {
    let mut v = b"6529.Loan.Witness".to_vec();
    v.extend(data);
    keccak256(&v)
}
impl Run {
    fn receipt(&self, id: B32, role: u8, round: u32, spent: bool) -> Vec<u8> {
        let mut k = vec![0x17, 0x56];
        k.extend(pending(id, role, round));
        k.push(if spent { role | 128 } else { role });
        self.s.get(&k).unwrap().unwrap()
    }
    fn reserve(&self, id: B32, role: u8, round: u32) -> u128 {
        held_money::held(&self.s, &pending(id, role, round), &self.cur()).unwrap()
    }
    fn claim(&self, id: B32, role: u8, round: u32, who: u8) -> Value {
        let raw = self.receipt(id, role, round, false);
        assert_eq!(raw.len(), 668);
        assert_eq!(&raw[..5], &[0x17, 0x56, 0, 2, role]);
        assert_eq!(&raw[5..37], &actions::NET);
        assert_eq!(&raw[37..69], &id);
        assert_eq!(&raw[189..194], &[0x17, 0x40, 0, 1, 2]);
        assert_eq!(&raw[356..360], &[0x17, 0x53, 0, 1]);
        assert_eq!(&raw[524..528], &round.to_be_bytes());
        assert_eq!(&raw[528..532], &[0x17, 0x56, 0, 1]);
        if role != 6 {
            assert_eq!(self.reserve(id, role, round), u128::from_be_bytes(raw[173..189].try_into().unwrap()))
        }
        let locked = if role == 6 { digest(&self.s.get(&keys::unit(&W, 1, 1)).unwrap().unwrap()) } else { ZERO32 };
        S(vec![
            b(id),
            N(role.into()),
            N(round.into()),
            b(digest(&raw)),
            b(locked),
            b(person(who)),
            b(addr(who)),
            b(addr(who)),
            N(0),
        ])
    }
}

#[test]
fn earlier_lender_has_a_separate_claim_and_final_lender_takes_title_once() {
    let mut x = Run::new();
    let root = x.units(W, 1, 1, true);
    let bind = chain_exec::handlers::market::unit_bind(&root, 1, 1, &x.unit(W, 1));
    let id = x.offer(bind);
    let fund = |mode, price, round| S(vec![b(id), N(mode), N(price), N(0), N(round), b(bind), N(110)]);
    x.pay(2, 0x1453, fund(1, 1000, 0));
    let settle = |mode, price, right| S(vec![b(id), N(mode), N(price), N(right)]);
    x.now = T + 30 * DAY;
    x.pay(2, 0x1454, settle(3, 0, 0));
    x.now += 5 * DAY;
    x.attempt(3, 0x1453, fund(2, 1100, 0), 0x1001);
    x.pay(3, 0x1453, fund(2, 1100, 1));
    x.attempt(1, 0x1454, settle(2, 1209, 0), 0x34a1);
    x.now += 30 * DAY;
    x.pay(3, 0x1454, settle(3, 0, 0));
    x.now += 10 * DAY - 1;
    x.attempt(3, 0x1454, settle(4, 0, 110), 0x3497);
    x.now += 1;
    x.attempt(3, 0x1454, settle(4, 0, 109), 0x349a);
    x.pay(3, 0x1454, settle(4, 0, 110));
    assert_eq!(x.cash(5), BAL + 110);
    assert_eq!(x.unit(W, 1).holder, addr(1));
    assert_eq!(x.unit(W, 1).lock_ref, id);
    x.attempt(1, 0x1454, settle(2, 1210, 0), 0x1002);
    let title = x.claim(id, 6, 2, 3);
    let mut stale = title.as_struct().unwrap().to_vec();
    stale[4] = b([41; 32]);
    x.attempt(3, 0x145b, S(stale), 0x1001);
    x.pay(3, 0x145b, title.clone());
    x.attempt(3, 0x145b, title, 0x100c);
    let old = x.claim(id, 4, 1, 2);
    let proceeds = x.claim(id, 3, 0, 1);
    x.pay(2, 0x145b, old.clone());
    x.attempt(2, 0x145b, old, 0x100c);
    x.pay(1, 0x145b, proceeds);
    assert_eq!((x.cash(5), x.cash(2), x.cash(1)), (BAL + 110, BAL + 1100, BAL + 1000));
    assert_eq!((x.principal_cash(3), x.principal_cash(2)), (BAL - 1210, BAL - 1000));
    let u = x.unit(W, 1);
    assert_eq!((u.holder, u.basis, u.flags, u.lock_ref), (addr(3), 1100, 0, ZERO32));
    assert_eq!(x.holding(W, 1).quantity, 0);
    assert_eq!(x.holding(W, 3).quantity, 1);
}

#[test]
fn changing_the_anchor_preserves_the_claim_and_requires_its_current_cycle() {
    use chain_exec::{bindings, membership};
    let mut x = Run::new();
    let root = x.units(W, 1, 1, true);
    let bind = chain_exec::handlers::market::unit_bind(&root, 1, 1, &x.unit(W, 1));
    let id = x.offer(bind);
    x.pay(2, 0x1453, S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind), N(100)]));
    let who = person(1);
    let payment = x.claim(id, 3, 0, 1);
    let original = x.receipt(id, 3, 0, false);
    let first = wallet(1).address();
    let new = wallet(11).address();
    // These are actual forward, reverse and generation changes. Only the
    // membership transition is supplied by the test harness.
    membership::bind(&mut x.s, &who, &new, membership::VIA_JOINED, 2, x.height, x.p.ptdh()).unwrap();
    membership::unbind(&mut x.s, &who, &first, &x.p.rules).unwrap();
    assert!(bindings::fix_anchor(&mut x.s, &who).unwrap());
    let mut dest = payment.as_struct().unwrap().to_vec();
    dest[7] = b(addr(11));
    dest[8] = N(2);
    x.request(11, who, (0x145b, 1), S(dest), 0x1004);
    x.request(11, who, (0x145b, 1), payment.clone(), 0x1004);
    assert_eq!(x.reserve(id, 3, 0), 1000);
    assert_eq!(x.receipt(id, 3, 0, false), original);
    assert_eq!(x.cash(1), BAL);
    assert_eq!(x.cash(11), 0);
    membership::bind(&mut x.s, &who, &first, membership::VIA_JOINED, 3, x.height, x.p.ptdh()).unwrap();
    membership::unbind(&mut x.s, &who, &new, &x.p.rules).unwrap();
    assert!(bindings::fix_anchor(&mut x.s, &who).unwrap());
    x.attempt(1, 0x145b, payment.clone(), 0x1001);
    assert_eq!(x.reserve(id, 3, 0), 1000);
    let mut current = payment.as_struct().unwrap().to_vec();
    current[8] = N(3);
    x.pay(1, 0x145b, S(current.clone()));
    x.attempt(1, 0x145b, S(current), 0x100c);
    assert_eq!(x.cash(1), BAL + 1000);
    assert_eq!(x.reserve(id, 3, 0), 0);
    assert_eq!(x.receipt(id, 3, 0, false), original);
    assert_eq!(x.receipt(id, 3, 0, true)[100..], 3u32.to_be_bytes());
}
