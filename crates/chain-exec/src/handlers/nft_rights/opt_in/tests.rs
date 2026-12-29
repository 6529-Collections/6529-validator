use super::*;
use crate::{
    typed::{Covenant, Power, Split},
    Block, EntryOrdinal,
};
use chain_tx::{
    header::TxHeader,
    ids,
    market_ops::{side, OrderCreate},
    rules::Rules,
    versions,
};
use Movement::*;
const RATE: u64 = 167;
const CREATOR: B32 = [99; 32];
const TIME: u64 = 900_000;
const EXPIRE: u64 = TIME + 90_000;
const SLOT: u8 = 7;
const A: Piece = unit(11);
const B: Piece = unit(12);
const C: Piece = unit(13);
const D: Piece = unit(14);
const fn unit(n: u8) -> Piece {
    Piece { work: [n; 32], class: 2, serial: 1 }
}
fn wallet(n: u8) -> B32 {
    address_word(&[n; 20])
}
fn profile(v: u32) -> Params {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=v {
        r.version = n;
        r.define(versions::definition(n).unwrap());
        if let Some(params) = versions::entry_params(n) {
            r.apply_params(&params).unwrap();
        }
    }
    if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.issuance_start_day = 20810;
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    }
    assert!(r.joint_19() && r.direct_orders3());
    assert!(r.accepts_op(0x140c, 1) && r.accepts_op(0x140e, 1));
    for op in 0x1447..=0x144a {
        assert!(!r.accepts_op(op, 1));
    }
    Params::new(r)
}
fn terms(p: Piece) -> Declaration {
    let slots = if p == B {
        vec![(SLOT, vec![(C.work, C.class)])]
    } else {
        vec![(SLOT, vec![(B.work, B.class), (C.work, C.class)])]
    };
    let parents = if p == C { vec![B.work] } else { vec![] };
    let steps = if p == C { vec![Step::TimeFree(TIME - 1), Step::Equip, Step::TimeFree(EXPIRE)] } else { vec![] };
    Declaration { work: p.work, index: p.class, cap: 64, vaultable: true, container: true, slots, parents, steps }
}
fn resolve<T>(p: &Params, at: At, creator: B32, w: u8, n: u8, cap: u64, f: impl FnOnce(&Cx<'_>) -> T) -> T {
    let h = TxHeader {
        principal: creator,
        key_type: 1,
        key_id: wallet(w),
        fee_mode: 3,
        rule_version: p.version,
        max_work: cap,
        ..Default::default()
    };
    let signer =
        if creator == ZERO32 { Signer::PreIdentity { address: [w; 20] } } else { Signer::Wallet { address: [w; 20] } };
    let m = Meter::new(cap, work::sig_work(1).unwrap(), p.state_ru_per_byte.into());
    let b = Block { height: at.height, time_ms: at.time };
    let cx = Cx {
        header: &h,
        tx_id: &[n; 32],
        signer: &signer,
        block: &b,
        params: p,
        tdh: &crate::tdh::HeldLists::new(),
        rosters: &crate::consensus::NoRosters,
        meter: &m,
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    f(&cx)
}

struct World {
    history: Replay,
    state: State,
    selected: Selected,
    p: Params,
    n: u8,
}
impl World {
    fn blank(v: u32) -> Self {
        let p = profile(v);
        let at = At { network: p.network_id, rule: v, parent: [88; 32], height: 700, ordinal: 0, time: TIME };
        let mut state = State::new();
        records::write(&mut state, &keys::receivable(&[1; 20]), vec![]).unwrap();
        let cov = Covenant {
            delay_days: 7,
            powers: [no::power::MINT, no::power::ADD_CLASS]
                .map(|power| Power { power, holder: no::holder::CREATOR, rule: no::rule::PRIMARY, ..Power::default() })
                .to_vec(),
        };
        for item in [A, B, C, D] {
            let work = Work {
                status: Work::OPEN,
                birth_currency: p.currency_asset,
                creators: vec![CREATOR],
                class_count: 1,
                mutability: mutability::FROZEN,
                content_version: 1,
                manifest_hash: [71; 32],
                state_root: [72; 32],
                ..Default::default()
            };
            typed::put(&mut state, &keys::work(&item.work), &work).unwrap();
            typed::put(&mut state, &keys::covenant(&item.work), &cov).unwrap();
            typed::put(
                &mut state,
                &keys::nft_class(&item.work, 1),
                &NftClass {
                    role: no::role::EDITION,
                    variation: no::variation::IDENTICAL,
                    supply_rule: no::supply::FIXED,
                    cap: 8,
                    numbering: numbering::AT_MINT,
                    binding: binding::FREE,
                    gift_rule: no::gift::FREE,
                    ..Default::default()
                },
            )
            .unwrap();
            for kind in [no::split::PRIMARY, no::split::RESALE] {
                let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: wallet(3), bps: 10_000 };
                typed::put(&mut state, &keys::split(&item.work, kind), &Split { shares: vec![share] }).unwrap();
            }
        }
        Self { state, p, selected: Selected::start(at).unwrap(), history: Replay::begin(at, at).unwrap(), n: 1 }
    }
    fn launch(&mut self, request: Request<'_>, creator: B32, owner: u8, cap: u64, rate: u64) -> Check<Journal> {
        let pos = Position {
            at: self.selected.current,
            before: self.state.roots(),
            transaction: [self.n; 32],
            wallet: wallet(owner),
            principal: creator,
        };
        let saved = (self.selected.paths.len(), self.selected.used.len(), self.selected.accepted.len());
        let intent = request.observation(pos)?;
        let answer = resolve(&self.p, pos.at, creator, owner, self.n, cap, |cx| {
            apply(
                &mut self.state,
                &mut self.selected,
                &self.history,
                cx,
                Reviewed { position: pos, request, intent },
                rate,
            )
        });
        if let Ok(journal) = &answer {
            let seen = match request {
                Request::New(t) => {
                    let key = Declaration::read(t).unwrap().piece().key(DECL);
                    Some((
                        key,
                        Seen {
                            position: pos,
                            after: self.state.roots(),
                            change: Change::Birth { terms: t.to_vec(), creator },
                        },
                    ))
                }
                Request::Edit(edit) => {
                    let event = journal.events.unwrap();
                    assert_eq!(event.parent, edit.parent.item);
                    assert_eq!(event.child, edit.child.item);
                    event.step.map(|step| {
                        let item = event.child;
                        let source = self.history.writes[&item.key(DECL)].position.transaction;
                        let change = Change::Fired { source, item, slot: event.slot, step, parent: event.parent };
                        (item.key(MARK), Seen { position: pos, after: self.state.roots(), change })
                    })
                }
            };
            self.history.observe(pos.at, seen).unwrap();
            assert!(self.history.consumed.insert(pos.transaction));
            self.n += 1;
        } else {
            assert_eq!(pos.before, self.state.roots());
            assert_eq!(pos.at, self.selected.current);
            assert_eq!(saved, (self.selected.paths.len(), self.selected.used.len(), self.selected.accepted.len()));
        }
        answer
    }
    fn create(&mut self, d: &Declaration) -> Check<Journal> {
        self.launch(Request::New(&d.bytes()?), CREATOR, 9, self.p.max_tx_work, RATE)
    }
    fn mint(&mut self, p: Piece, q: u64) {
        let m = no::NftMint {
            work_id: p.work,
            class_index: p.class,
            mints: vec![no::MintEntry { recipient_kind: no::recipient::ADDRESS, recipient: wallet(1), quantity: q }],
            ..Default::default()
        };
        let at = self.selected.current;
        resolve(&self.p, at, CREATOR, 9, self.n, self.p.max_tx_work, |cx| {
            let mut o = Overlay::new(&self.state);
            nft::mint(&mut o, cx, &m).unwrap();
            let diff = o.into_diff();
            self.state.apply(&diff).unwrap();
        });
        self.history.observe(at, None).unwrap();
        self.selected.current.ordinal += 1;
        self.n += 1;
        assert_eq!(p.load(&self.state).unwrap().holder, wallet(1));
    }
    fn new(v: u32) -> Self {
        let mut w = Self::blank(v);
        for item in [A, B, C, D] {
            let r = w.create(&terms(item)).unwrap();
            assert_eq!(r.code, None);
            w.mint(item, 3);
        }
        w.advance(TIME + 1);
        w
    }
    fn advance(&mut self, time: u64) {
        let old = self.selected.current;
        let mut block = [self.n; 32];
        block[..8].copy_from_slice(&old.height.to_be_bytes());
        let next = At { parent: block, height: old.height + 1, time, ordinal: 0, rule: self.p.version, ..old };
        self.history.seal(old, next.parent, next).unwrap();
        self.selected.next(old, next).unwrap();
    }
    fn review(&self, p: Piece, what: Movement) -> Intent {
        Intent::review(&self.state, p, what).unwrap()
    }
    fn edit(&mut self, p: Piece, what: Movement) -> Check<Journal> {
        let i = Intent::review(&self.state, p, what)?;
        self.launch(Request::Edit(&i), ZERO32, 1, self.p.max_tx_work, RATE)
    }
    fn view(&self, p: Piece) -> Check<Description> {
        let meter = Meter::unlimited();
        let view = self.history.inspect(&meter, self.p.prices().read())?;
        describe(&self.state, &self.selected, &view, self.selected.current, p, &meter, RATE)
    }
    fn ordinary(&self, p: Piece) -> Check<()> {
        let meter = Meter::unlimited();
        let view = self.history.inspect(&meter, self.p.prices().read())?;
        ordinary_guard(&self.state, &self.selected, &view, self.selected.current, p, &meter, RATE)
    }
    fn sale(&mut self, p: Piece) -> Check<()> {
        self.ordinary(p)?;
        let bind = Record::capture(&self.state, p)?.unit;
        let o = OrderCreate {
            side: side::SELL,
            work_id: p.work,
            class_index: p.class,
            serial: p.serial,
            quantity: 1,
            unit_price: 200,
            end_unit_price: 200,
            pay_asset: self.p.currency_asset,
            start_ms: TIME,
            expires_ms: TIME + 3_600_000,
            taker: ZERO32,
            maker_fee: Default::default(),
            bind,
            min_keep: 0,
        };
        resolve(&self.p, self.selected.current, ZERO32, 1, self.n, self.p.max_tx_work, |cx| {
            let mut draft = Overlay::new(&self.state);
            crate::handlers::market::order_create(&mut draft, cx, &o).map_err(|_| Stop::Unsupported)?;
            let diff = draft.into_diff();
            self.state.apply(&diff).map_err(|_| Stop::Accounting)?;
            self.history.observe(self.selected.current, None)?;
            self.selected.current.ordinal += 1;
            self.n += 1;
            Ok(())
        })
    }
}

#[test]
fn only_native_creation_and_exact_private_declaration_can_open_a_class() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut w = World::blank(v);
        let d = terms(C);
        let bytes = d.bytes().unwrap();
        assert_eq!(Declaration::read(&bytes), Ok(d.clone()));
        for n in 0..bytes.len() {
            assert!(Declaration::read(&bytes[..n]).is_err())
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(Declaration::read(&extra), Err(Stop::Shape));
        let mut flag = bytes.clone();
        flag[48] = 2;
        assert!(Declaration::read(&flag).is_err());
        let mut bad = d.clone();
        bad.parents.push(B.work);
        assert!(bad.bytes().is_err());
        bad = d.clone();
        bad.steps.push(Step::Equip);
        assert!(bad.bytes().is_err());
        bad = d.clone();
        bad.steps.push(Step::TimeFree(TIME));
        assert!(bad.bytes().is_err());
        bad = d.clone();
        bad.index = 1;
        assert_eq!(w.create(&bad), Err(Stop::Birth));
        assert_eq!(w.launch(Request::New(&bytes), [7; 32], 9, w.p.max_tx_work, RATE), Err(Stop::Birth));
        let r = w.create(&d).unwrap();
        assert!(r.bytes > bytes.len() as u64);
        assert_eq!(w.create(&d), Err(Stop::Birth));
        w.mint(C, 3);
        let c = C.edition(&w.state).unwrap();
        assert_eq!((c.schedule_steps, c.minted, c.binding), (3, 3, binding::FREE));
        let k = C.key(DECL);
        let b = get(&w.state, &k).unwrap().unwrap();
        let capture = &w.selected.accepted[&(700, 0)];
        assert_eq!(b, birth_record(capture.position, &CREATOR, &bytes));
        assert_eq!(get(&w.state, &keys::class_terms(&C.work, C.class)), Ok(None));
        assert_eq!(w.view(C).unwrap().binding_step, 1);
        println!(
            "v{v} opening bytes={} reads={} historical={} op={} total={}",
            r.bytes, r.reads, r.historical, r.ops, r.total
        );
    }
}

#[test]
fn raw_markers_cannot_replace_selected_pairs_or_survive_a_changed_branch() {
    let mut w = World::new(19);
    let dkey = C.key(DECL);
    let origin = w.selected.paths[&dkey].clone();
    let fresh = w.review(B, Equip(C, SLOT));
    w.selected.paths.remove(&dkey);
    assert_eq!(w.edit(B, Equip(C, SLOT)), Err(Stop::History));
    w.selected.paths.insert(dkey.clone(), origin.clone());
    w.selected.paths.get_mut(&dkey).unwrap().position.at.ordinal += 1;
    assert_eq!(w.view(C), Err(Stop::History));
    w.selected.paths.insert(dkey.clone(), origin);
    let k = C.key(MARK);
    put(&mut w.state, &k, mark_record(2)).unwrap();
    assert_eq!(w.edit(B, Equip(C, SLOT)), Err(Stop::History));
    w.state.delete(&k).unwrap();
    w.launch(Request::Edit(&fresh), ZERO32, 1, w.p.max_tx_work, RATE).unwrap();
    let path = w.selected.paths[&k].clone();
    let saved = w.selected.anchors[&701];
    w.selected.anchors.insert(701, [77; 32]);
    assert_eq!(w.view(C), Err(Stop::History));
    w.selected.anchors.insert(701, saved);
    let original = w.selected.paths[&dkey].clone();
    w.selected.paths.insert(k.clone(), original);
    assert_eq!(w.view(C), Err(Stop::History));
    w.selected.paths.insert(k.clone(), path);
    w.selected.paths.get_mut(&k).unwrap().proof.value = Some(mark_record(3));
    assert_eq!(w.view(C), Err(Stop::History));
    assert_eq!(w.state.get(&k).unwrap(), Some(mark_record(2)));
}

#[test]
fn typed_state_event_roots_and_the_current_owner_agree() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut w = World::new(v);
        let p = B.load(&w.state).unwrap();
        let ch = C.load(&w.state).unwrap();
        let before = Record::capture(&w.state, B).unwrap();
        let r = w.edit(B, Equip(C, SLOT)).unwrap();
        let e = r.events.unwrap();
        assert_eq!((e.kind, e.slot, e.step), (58, SLOT, Some(2)));
        let p1 = B.load(&w.state).unwrap();
        let ch1 = C.load(&w.state).unwrap();
        let fields = (2u64 << 56) | (2 << 8) | u64::from(SLOT);
        let first = event_root(&ch.history_root, 58, TIME + 1, &e.cause, &wallet(1), &B.id(), fields, 1);
        assert_eq!(
            ch1.history_root,
            event_root(&first, 63, TIME + 1, &e.cause, &wallet(1), &ZERO32, class_quantity(2, 2), 0)
        );
        assert_eq!(
            p1.history_root,
            event_root(&p.history_root, 58, TIME + 1, &e.cause, &wallet(1), &C.id(), fields, 1)
        );
        let raw = get(&w.state, &B.key(BAG)).unwrap().unwrap();
        assert_eq!(raw.len(), 17 + 113);
        assert_eq!(w.view(B).unwrap().entries, 1);
        assert_ne!(w.view(B).unwrap().unit.unit, before.unit);
        let observed = w.view(C).unwrap();
        assert_eq!(
            (observed.holder, observed.outer, observed.binding_step, observed.restricted),
            (None, Some(B.id()), 2, true)
        );
        assert_eq!(observed.history_root, ch1.history_root);
        let class = C.edition(&w.state).unwrap();
        assert_eq!(class.excluded_qty, 1);
        let owner: Owned = typed::get(&w.state, &keys::owned(Owned::WORK, &C.work, &wallet(1))).unwrap();
        let h: Holding = typed::get(&w.state, &keys::holding(&C.work, 2, &wallet(1))).unwrap();
        assert_eq!((h.quantity, owner.quantity, h.qty_ms, owner.qty_ms), (2, 2, 2, 2));
        w.advance(TIME + 4);
        let r = w.edit(B, Remove(SLOT)).unwrap();
        let end = r.events.unwrap();
        assert_eq!((end.kind, end.slot, end.step), (59, SLOT, None));
        let old = w.view(C).unwrap();
        assert_eq!((old.holder, old.outer, old.restricted), (Some(wallet(1)), None, true));
        assert_eq!(
            old.history_root,
            event_root(&ch1.history_root, 59, TIME + 4, &end.cause, &wallet(1), &B.id(), fields, 1)
        );
        assert_eq!(old.unit.nonce, ch.nonce + 2);
        assert_eq!(w.view(B).unwrap().entries, 0);
        let h: Holding = typed::get(&w.state, &keys::holding(&C.work, 2, &wallet(1))).unwrap();
        assert_eq!((h.quantity, h.qty_ms, h.avg_acquired_ms), (3, 8, TIME + 1));
        assert_eq!(C.edition(&w.state).unwrap().excluded_qty, 0);
        let again = w.edit(B, Equip(C, SLOT)).unwrap();
        assert_eq!(again.events.unwrap().step, None);
        assert_eq!(w.edit(B, Withdraw(C)).unwrap().events.unwrap().slot, SLOT);
    }
}

#[test]
fn expiry_lifts_only_the_required_parent_and_issued_markers_remain_local() {
    let mut w = World::new(19);
    let c2 = Piece { serial: 2, ..C };
    assert_eq!(w.edit(A, Equip(C, SLOT)), Err(Stop::Slot));
    w.edit(B, Equip(C, SLOT)).unwrap();
    w.edit(B, Remove(SLOT)).unwrap();
    assert_eq!(w.edit(B, Deposit(C)), Err(Stop::Bound));
    assert!(w.ordinary(C).is_err());
    assert_eq!(w.ordinary(c2), Ok(()));
    w.advance(EXPIRE - 1);
    assert_eq!(w.edit(A, Equip(C, SLOT)), Err(Stop::Slot));
    w.advance(EXPIRE);
    assert_eq!(w.edit(A, Equip(C, SLOT + 1)), Err(Stop::Slot));
    assert_eq!(w.edit(A, Equip(C, SLOT)).unwrap().events.unwrap().step, None);
    w.edit(A, Remove(SLOT)).unwrap();
    assert_eq!(w.edit(A, Equip(c2, SLOT)).unwrap().events.unwrap().step, None);
    assert_eq!(get(&w.state, &c2.key(MARK)), Ok(None));
    assert_eq!(get(&w.state, &C.key(MARK)), Ok(Some(mark_record(2))));
    assert_eq!(w.ordinary(C), Ok(()));
    assert_eq!(w.view(C).unwrap().binding_step, 3);
}

#[test]
fn missing_history_or_currency_retirement_never_traps_a_current_owner() {
    let mut w = World::new(19);
    w.edit(B, Equip(C, SLOT)).unwrap();
    w.edit(A, Deposit(B)).unwrap();
    assert_eq!(w.edit(D, Deposit(A)), Err(Stop::Depth));
    assert_eq!(w.edit(B, Remove(SLOT)), Err(Stop::Custody));
    w.selected.paths.clear();
    w.selected.accepted.clear();
    w.p = profile(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
    w.advance(EXPIRE + 1);
    assert!(w.view(B).is_err());
    let i = w.review(A, Withdraw(B));
    assert_eq!(w.launch(Request::Edit(&i), ZERO32, 2, w.p.max_tx_work, RATE), Err(Stop::Custody));
    let q = return_bound(&w.p, RATE).unwrap();
    let first = w.launch(Request::Edit(&i), ZERO32, 1, q, RATE).unwrap();
    assert!(first.total <= q);
    assert_eq!(B.load(&w.state).unwrap().holder, wallet(1));
    let r = w.edit(B, Remove(SLOT)).unwrap();
    assert!(r.total <= q);
    assert_eq!(C.load(&w.state).unwrap().holder, wallet(1));
    assert_eq!(w.edit(A, Deposit(C)), Err(Stop::Retirement));
    assert_eq!(w.edit(A, Withdraw(B)), Err(Stop::Missing));
}

#[test]
fn a_stale_slot_cannot_choose_another_child_or_replay_an_earlier_request() {
    let mut w = World::new(19);
    w.edit(B, Equip(C, SLOT)).unwrap();
    let old = w.review(B, Remove(SLOT));
    let oldpos = Position {
        at: w.selected.current,
        before: w.state.roots(),
        transaction: [90; 32],
        wallet: wallet(1),
        principal: ZERO32,
    };
    w.edit(B, Remove(SLOT)).unwrap();
    w.edit(B, Equip(C, SLOT)).unwrap();
    assert_eq!(w.launch(Request::Edit(&old), ZERO32, 1, w.p.max_tx_work, RATE), Err(Stop::Stale));
    let saved = w.state.roots();
    let renewed = w.review(B, Remove(SLOT));
    let result = resolve(&w.p, oldpos.at, ZERO32, 1, 90, w.p.max_tx_work, |c| {
        apply(
            &mut w.state,
            &mut w.selected,
            &w.history,
            c,
            Reviewed {
                position: oldpos,
                request: Request::Edit(&renewed),
                intent: Request::Edit(&renewed).observation(oldpos).unwrap(),
            },
            RATE,
        )
    });
    assert_eq!(result, Err(Stop::Stale));
    assert_eq!(w.state.roots(), saved);
    let current = w.selected.current;
    w.advance(EXPIRE);
    let meter = Meter::unlimited();
    let view = w.history.inspect(&meter, w.p.prices().read()).unwrap();
    assert_eq!(describe(&w.state, &w.selected, &view, current, B, &meter, RATE), Err(Stop::Stale));
    let i = w.review(B, Remove(SLOT));
    w.edit(B, Remove(SLOT)).unwrap();
    w.edit(B, Equip(Piece { serial: 2, ..C }, SLOT)).unwrap();
    assert_eq!(w.launch(Request::Edit(&i), ZERO32, 1, w.p.max_tx_work, RATE), Err(Stop::Stale));
}

#[test]
fn unsupported_sales_stop_before_an_order_and_free_units_still_reach_the_native_market() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut w = World::new(v);
        w.edit(B, Equip(C, SLOT)).unwrap();
        let root = w.state.roots();
        assert_eq!(w.sale(B), Err(Stop::Custody));
        assert_eq!(w.sale(C), Err(Stop::Custody));
        assert_eq!(root, w.state.roots());
        w.edit(B, Remove(SLOT)).unwrap();
        assert_eq!(w.sale(C), Err(Stop::Bound));
        w.advance(EXPIRE);
        w.sale(C).unwrap();
        assert_ne!(C.load(&w.state).unwrap().flags & Unit::LOCKS, 0);
        assert!(w.edit(B, Deposit(C)).is_err());
    }
}

#[test]
fn failed_growth_and_each_exact_metered_exit_are_atomic() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        for (action, exit) in [(Deposit(C), Withdraw(C)), (Equip(C, SLOT), Remove(SLOT))] {
            let mut refw = World::new(v);
            let expected = refw.edit(B, action).unwrap();
            let price = refw.edit(B, exit).unwrap();
            assert_eq!(expected.historical, 11);
            assert_eq!(price.historical, 0);
            let mut w = World::new(v);
            let i = w.review(B, action);
            let before = w.state.roots();
            assert!(w.launch(Request::Edit(&i), ZERO32, 1, expected.total - 1, RATE).is_err());
            assert_eq!(get(&w.state, &C.key(MARK)), Ok(None));
            assert_eq!(w.state.roots(), before);
            let r = w.launch(Request::Edit(&i), ZERO32, 1, expected.total, RATE).unwrap();
            assert_eq!(r, expected);
            let de = w.review(B, exit);
            assert!(w.launch(Request::Edit(&de), ZERO32, 1, price.total - 1, RATE).is_err());
            assert_eq!(w.view(B).unwrap().entries, 1);
            assert_eq!(w.launch(Request::Edit(&de), ZERO32, 1, price.total, RATE), Ok(price));
            let max = return_bound(&w.p, RATE).unwrap();
            for event in [&expected, &price] {
                println!(
                    "v{v} code={:04x} bytes={} reads={} historical={} ops={} total={} bound={}",
                    event.code.unwrap(),
                    event.bytes,
                    event.reads,
                    event.historical,
                    event.ops,
                    event.total,
                    max
                );
            }
        }
    }
}

#[test]
fn ownership_grants_and_legacy_records_cannot_create_consent() {
    let mut w = World::new(19);
    let r = w.review(B, Deposit(C));
    assert_eq!(w.launch(Request::Edit(&r), ZERO32, 2, w.p.max_tx_work, RATE), Err(Stop::Custody));
    let key = keys::unit_rights(&C.work, C.class, C.serial);
    let mut raw = key[..2].to_vec();
    raw.extend([0, 1]);
    put(&mut w.state, &key, raw).unwrap();
    assert_eq!(w.edit(B, Deposit(C)), Err(Stop::Granted));
    w.state.delete(&key).unwrap();
    let ck = C.key(DECL);
    let birth = get(&w.state, &ck).unwrap().unwrap();
    w.state.delete(&ck).unwrap();
    assert_eq!(w.edit(B, Deposit(C)), Err(Stop::Birth));
    assert_eq!(w.ordinary(C), Err(Stop::History));
    let mut raw = birth;
    raw[9] ^= 1;
    put(&mut w.state, &ck, raw).unwrap();
    assert_eq!(w.edit(B, Deposit(C)), Err(Stop::History));
    assert!(w.launch(Request::Edit(&r), ZERO32, 1, w.p.max_tx_work, 0).is_err());
}

#[test]
fn interrupted_owner_accounting_rolls_back_the_vault_and_step_on_both_sides() {
    let mut w = World::new(19);
    let key = keys::owned(Owned::WORK, &C.work, &wallet(1));
    let saved = get(&w.state, &key).unwrap().unwrap();
    w.state.delete(&key).unwrap();
    assert_eq!(w.edit(B, Equip(C, SLOT)), Err(Stop::Accounting));
    assert_eq!(get(&w.state, &C.key(MARK)), Ok(None));
    assert_eq!(get(&w.state, &B.key(BAG)), Ok(None));
    put(&mut w.state, &key, saved).unwrap();
    w.edit(B, Equip(C, SLOT)).unwrap();
    let mut o: Owned = typed::get(&w.state, &key).unwrap();
    o.last_update_ms = EXPIRE;
    typed::put(&mut w.state, &key, &o).unwrap();
    assert_eq!(w.edit(B, Remove(SLOT)), Err(Stop::Accounting));
    assert_eq!(w.view(B).unwrap().entries, 1);
    assert_eq!(w.view(C).unwrap().outer, Some(B.id()));
}

#[test]
fn a_different_success_recipient_or_slot_cannot_supply_review() {
    let mut w = World::blank(19);
    let original = terms(C).bytes().unwrap();
    let mut revised = terms(C);
    revised.parents = vec![A.work];
    let switched = revised.bytes().unwrap();
    let at = w.selected.current;
    let pos = Position { at, before: w.state.roots(), transaction: [1; 32], wallet: wallet(9), principal: CREATOR };
    let foreign = Request::New(&original).observation(pos).unwrap();
    assert_ne!(foreign, Request::New(&original).observation(Position { principal: [12; 32], ..pos }).unwrap());
    let r = resolve(&w.p, at, CREATOR, 9, 1, w.p.max_tx_work, |cx| {
        apply(
            &mut w.state,
            &mut w.selected,
            &w.history,
            cx,
            Reviewed { position: pos, request: Request::New(&switched), intent: foreign },
            RATE,
        )
    });
    assert_eq!(r, Err(Stop::Stale));
    assert_eq!(w.state.roots(), pos.before);
    let w = World::new(19);
    let pos = Position {
        at: w.selected.current,
        before: w.state.roots(),
        transaction: [60; 32],
        wallet: wallet(1),
        principal: ZERO32,
    };
    let i = w.review(B, Equip(C, SLOT));
    let r = Request::Edit(&i);
    let digest = r.observation(pos).unwrap();
    assert_ne!(digest, r.observation(Position { wallet: wallet(2), ..pos }).unwrap());
    assert_ne!(digest, Request::Edit(&w.review(B, Equip(C, SLOT + 1))).observation(pos).unwrap());
    assert_ne!(digest, Request::Edit(&w.review(B, Equip(Piece { serial: 2, ..C }, SLOT))).observation(pos).unwrap());
    assert_ne!(digest, Request::Edit(&w.review(B, Deposit(C))).observation(pos).unwrap());
}

#[test]
fn full_width_retains_the_first_and_last_affordable_returns_after_eviction() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut w = World::new(v);
        for _ in 0..9 {
            w.mint(B, 3);
        }
        w.mint(B, 2);
        let q = return_bound(&w.p, RATE).unwrap();
        let mut entered = Vec::new();
        for serial in 1..=32 {
            let k = Piece { serial, ..B };
            let receipt = w.edit(A, Deposit(k)).unwrap();
            assert!(receipt.total <= w.p.max_tx_work);
            entered.push(k);
        }
        let raw = get(&w.state, &A.key(BAG)).unwrap().unwrap();
        assert_eq!(raw.len(), 3633);
        assert_eq!(w.edit(A, Deposit(C)), Err(Stop::Full));
        assert_eq!(get(&w.state, &keys::holding(&B.work, 2, &wallet(1))), Ok(None));
        let final_held = Record::capture(&w.state, A).unwrap();
        w.selected.accepted.clear();
        w.selected.paths.clear();
        let mut highest = 0;
        let mut growth = 0;
        for k in entered {
            let old = w.state.roots();
            let req = w.review(A, Withdraw(k));
            let paid = w.launch(Request::Edit(&req), ZERO32, 1, q, RATE).unwrap();
            assert_ne!(old, w.state.roots());
            assert!(paid.total <= q);
            highest = highest.max(paid.total);
            growth = growth.max(paid.bytes);
        }
        assert!(growth > 0);
        assert_eq!(get(&w.state, &A.key(BAG)), Ok(None));
        assert_ne!(Record::capture(&w.state, A).unwrap().unit, final_held.unit);
        let h: Holding = typed::get(&w.state, &keys::holding(&B.work, 2, &wallet(1))).unwrap();
        let o: Owned = typed::get(&w.state, &keys::owned(Owned::WORK, &B.work, &wallet(1))).unwrap();
        assert_eq!((h.quantity, o.quantity), (32, 32));
        println!("full v{v} maximum={highest} newbytes={growth} bound={q}");
    }
}

#[test]
fn insufficient_owner_exit_room_keeps_the_child_in_its_wallet() {
    let mut w = World::new(19);
    let mut u = B.load(&w.state).unwrap();
    u.nonce = u64::MAX - 1;
    B.save(&mut w.state, &u).unwrap();
    assert_eq!(w.edit(A, Deposit(B)), Err(Stop::Accounting));
    u.nonce = u64::MAX - 2;
    B.save(&mut w.state, &u).unwrap();
    w.edit(A, Deposit(B)).unwrap();
    w.edit(A, Withdraw(B)).unwrap();
    assert_eq!(B.load(&w.state).unwrap().nonce, u64::MAX);
    let req = w.review(A, Deposit(C));
    let exceptional = 11_500;
    assert!(return_bound(&w.p, exceptional).unwrap() > w.p.max_tx_work);
    assert!(w.launch(Request::Edit(&req), ZERO32, 1, w.p.max_tx_work, exceptional).is_err());
    assert_eq!(C.load(&w.state).unwrap().holder, wallet(1));
}

#[test]
fn pruning_a_path_cannot_clear_an_accepted_equip() {
    let mut w = World::new(19);
    w.edit(B, Equip(C, SLOT)).unwrap();
    w.edit(B, Remove(SLOT)).unwrap();
    let key = C.key(MARK);
    w.selected.paths.remove(&key);
    w.state.delete(&key).unwrap();
    assert_eq!(w.view(C), Err(Stop::History));
    assert_eq!(w.sale(C), Err(Stop::History));
    assert_eq!(w.edit(B, Deposit(C)), Err(Stop::History));
    let k = C.key(DECL);
    w.selected.paths.remove(&k);
    w.state.delete(&k).unwrap();
    assert_eq!(w.ordinary(C), Err(Stop::History));
}

#[test]
fn capture_synthetic_records_for_the_existing_public_readers() {
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn capture(w: &World, phase: &str) {
        for (who, p) in [("parent", B), ("child", C)] {
            let current = w.view(p).unwrap();
            let u = p.load(&w.state).unwrap();
            let k = keys::unit(&p.work, p.class, p.serial);
            let value = get(&w.state, &k).unwrap().unwrap();
            let proof = w.state.prove(&k).unwrap();
            proof.verify(&w.state.roots().0).unwrap();
            assert_eq!(proof.value.as_ref(), Some(&value));
            assert_eq!(current.history_root, u.history_root);
            println!("raw {phase} {who} {} {} {}", hex(&value), hex(&current.unit.unit), hex(&u.history_root));
        }
        let raw = get(&w.state, &keys::nft_class(&C.work, C.class)).unwrap().unwrap();
        println!("raw {phase} class {}", hex(&raw));
    }
    let mut w = World::new(19);
    for (who, item) in [("parent", B), ("child", C)] {
        let bytes = get(&w.state, &keys::work(&item.work)).unwrap().unwrap();
        println!("raw birth {who} {}", hex(&bytes));
    }
    capture(&w, "before");
    let a = w.edit(B, Equip(C, SLOT)).unwrap().events.unwrap();
    println!("raw entered event {} {}", hex(&a.cause), a.time);
    capture(&w, "entered");
    w.advance(TIME + 5);
    let b = w.edit(B, Remove(SLOT)).unwrap().events.unwrap();
    println!("raw returned event {} {}", hex(&b.cause), b.time);
    capture(&w, "returned");
}

#[test]
fn a_sealed_height_is_identified_by_its_own_root_and_the_exact_selected_suffix() {
    let mut w = World::new(19);
    w.edit(B, Equip(C, SLOT)).unwrap();
    w.edit(B, Remove(SLOT)).unwrap();
    w.advance(TIME + 2);
    w.advance(TIME + 3);
    let p = w.history.cursor.parent;
    let c = w.history.checkpoint(&p, 701).unwrap();
    assert_ne!(c.root, ZERO32);
    assert_eq!(c.at.parent, w.selected.anchors[&701]);
    assert_eq!(c.root, w.selected.anchors[&702]);
    assert_ne!(c.root, c.at.parent);
    assert!(w.history.checkpoint(&[0; 32], 701).is_none());
    assert!(w.history.checkpoint(&p, 703).is_none());
    let sibling = Closed { root: [46; 32], ..c };
    w.history.points.insert(701, sibling);
    assert_eq!(w.view(C), Err(Stop::History));
    assert_eq!(w.sale(C), Err(Stop::History));
    w.history.points.insert(701, c);
    assert!(w.view(C).unwrap().restricted);
    w.selected.sealed.insert(701, sibling);
    assert_eq!(w.view(C), Err(Stop::History));
    w.selected.sealed.insert(701, c);
    let old = w.history.points.remove(&700).unwrap();
    assert_eq!(w.view(B), Err(Stop::History));
    w.history.points.insert(700, old);
    assert!(w.view(C).unwrap().restricted);
}

#[test]
fn a_new_cursor_or_partial_capture_cannot_prove_no_prior_step() {
    let mut w = World::new(19);
    let first = w.history.activation;
    let now = w.history.cursor;
    assert!(Replay::begin(first, now).is_err());
    w.history.start = now;
    assert_eq!(w.view(C), Err(Stop::History));
    w.history.start = first;
    w.history.complete = false;
    assert_eq!(w.edit(B, Equip(C, SLOT)), Err(Stop::History));
    w.history.complete = true;
    let mut other = w.history.clone();
    other.cursor.ordinal = 1;
    let meter = Meter::unlimited();
    let view = other.inspect(&meter, w.p.prices().read()).unwrap();
    assert_eq!(describe(&w.state, &w.selected, &view, now, C, &meter, RATE), Err(Stop::History));
    w.edit(B, Equip(C, SLOT)).unwrap();
    assert_eq!(w.view(C).unwrap().binding_step, 2);
    let marker = C.key(MARK);
    w.edit(B, Remove(SLOT)).unwrap();
    // Losing both the presentation records and the raw marker does not
    // remove the effect observed by the independent ordered replay.
    w.selected.paths.remove(&marker);
    w.selected.written.remove(&marker);
    w.state.delete(&marker).unwrap();
    assert_eq!(w.view(C), Err(Stop::History));
    assert_eq!(w.sale(C), Err(Stop::History));
}

#[test]
fn an_ordinary_edition_requires_valid_empty_history_for_both_keys() {
    let mut w = World::blank(19);
    let old = Piece { class: 1, ..C };
    w.mint(old, 1);
    w.advance(TIME + 2);
    assert_eq!(w.ordinary(old), Ok(()));
    w.history.complete = false;
    assert_eq!(w.ordinary(old), Err(Stop::History));
    w.history.complete = true;
    let k = old.key(MARK);
    w.selected.written.insert(k.clone(), (700, 0));
    assert_eq!(w.ordinary(old), Err(Stop::History));
    w.selected.written.remove(&k);
    put(&mut w.state, &k, mark_record(1)).unwrap();
    assert_eq!(w.ordinary(old), Err(Stop::History));
    w.state.delete(&k).unwrap();
    assert_eq!(w.ordinary(old), Ok(()));
    let original = w.state.roots();
    assert_eq!(w.sale(old), Ok(()));
    assert_ne!(w.state.roots(), original);
}

#[test]
fn even_completely_matching_mark_bytes_require_an_earlier_birth() {
    let mut w = World::blank(19);
    for p in [B, C] {
        w.create(&terms(p)).unwrap();
        w.mint(p, 3);
    }
    w.edit(B, Equip(C, SLOT)).unwrap();
    let k = C.key(MARK);
    let birth = C.key(DECL);
    let observed = w.history.writes[&k].clone();
    assert!(w.selected.written[&birth] < observed.position.at.id());
    assert!(w.view(C).unwrap().restricted);
    // Simulate a source handing back the right byte string at an earlier
    // ordinal, along with matching proof and receipt bookkeeping.
    let previous = observed.position.at.id();
    let mut incorrect = observed.clone();
    incorrect.position.at.ordinal = 1;
    let early = incorrect.position.at.id();
    assert!(early < w.selected.written[&birth]);
    w.history.writes.insert(k.clone(), incorrect.clone());
    let a = w.selected.accepted.remove(&previous).unwrap();
    w.selected.accepted.insert(early, Acceptance { position: incorrect.position, ..a });
    w.selected.written.insert(k.clone(), early);
    let p = w.selected.paths.get_mut(&k).unwrap();
    p.index = early;
    p.position = incorrect.position;
    assert_eq!(w.view(C), Err(Stop::History));
    w.edit(B, Remove(SLOT)).unwrap();
    assert_eq!(C.load(&w.state).unwrap().holder, wallet(1));
}

#[test]
fn a_missing_prefix_refuses_entry_but_never_redirects_or_obstructs_an_exit() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut w = World::new(v);
        w.edit(B, Equip(C, SLOT)).unwrap();
        let h = w.history.clone();
        w.history.complete = false;
        let r = w.review(B, Remove(SLOT));
        assert_eq!(w.launch(Request::Edit(&r), ZERO32, 2, w.p.max_tx_work, RATE), Err(Stop::Custody));
        let q = return_bound(&w.p, RATE).unwrap();
        let paid = w.launch(Request::Edit(&r), ZERO32, 1, q, RATE).unwrap();
        assert!(paid.total <= q);
        assert_eq!(C.load(&w.state).unwrap().holder, wallet(1));
        assert_eq!(w.edit(A, Equip(C, SLOT)), Err(Stop::History));
        // The observer still retained the completed writes. Restore only
        // after independent consistency and an exact one-position advance.
        assert_eq!(w.history.writes, h.writes);
        assert_eq!(w.history.cursor.ordinal, h.cursor.ordinal + 1);
        w.history.complete = h.complete;
        assert_eq!(w.edit(A, Equip(C, SLOT)), Err(Stop::Slot));
        w.advance(EXPIRE);
        w.edit(A, Equip(C, SLOT)).unwrap();
        w.edit(A, Remove(SLOT)).unwrap();
        assert_eq!(w.ordinary(C), Ok(()));
    }
}

#[test]
fn one_completed_body_and_ordinal_cannot_describe_a_different_action() {
    let mut w = World::new(19);
    w.edit(B, Equip(C, SLOT)).unwrap();
    w.edit(B, Remove(SLOT)).unwrap();
    w.advance(TIME + 2);
    let k = C.key(MARK);
    let valid = w.history.writes[&k].clone();
    for mismatch in 0..6 {
        let mut wrong = valid.clone();
        match mismatch {
            0 => wrong.position.at.ordinal += 1,
            1 => wrong.position.before.0[9] ^= 5,
            2 => wrong.after.1[9] ^= 5,
            3 => wrong.position.transaction[9] ^= 5,
            4 => {
                let Change::Fired { slot, .. } = &mut wrong.change else { panic!("missing step") };
                *slot += 1;
            }
            5 => {
                let Change::Fired { parent, .. } = &mut wrong.change else { panic!("missing step") };
                *parent = A;
            }
            _ => unreachable!(),
        };
        w.history.writes.insert(k.clone(), wrong);
        assert_eq!(w.view(C), Err(Stop::History));
        assert_eq!(w.sale(C), Err(Stop::History));
    }
    w.history.writes.insert(k, valid);
    assert_eq!(w.sale(C), Err(Stop::Bound));
    w.advance(EXPIRE);
    assert!(w.sale(C).is_ok());
}

#[test]
fn unverified_coverage_does_not_decide_the_future_successor_or_change_custody() {
    let mut w = World::new(19);
    w.edit(B, Deposit(C)).unwrap();
    let before = w.state.roots();
    let original = w.history.cursor;
    let next = At { height: original.height + 1, ordinal: 0, time: original.time + 1, parent: [97; 32], ..original };
    assert_eq!(w.history.seal(original, original.parent, next), Err(Stop::History));
    assert_eq!(w.history.seal(original, [96; 32], next), Err(Stop::History));
    assert_eq!(w.history.seal(original, next.parent, At { height: next.height + 1, ..next }), Err(Stop::History));
    assert_eq!(w.history.seal(At { ordinal: original.ordinal + 1, ..original }, next.parent, next), Err(Stop::History));
    assert_eq!(w.history.cursor, original);
    assert_eq!(w.state.roots(), before);
    w.edit(B, Withdraw(C)).unwrap();
    assert_eq!(C.load(&w.state).unwrap().holder, wallet(1));
}

#[test]
fn independent_lookups_include_both_interval_ends_and_every_effect_height() {
    struct Source<'a> {
        replay: &'a Replay,
        slot: Option<u64>,
        calls: Cell<u64>,
    }
    impl Checkpoints for Source<'_> {
        fn selected(&self, parent: &B32, h: u64) -> Option<Anchor> {
            self.calls.set(self.calls.get() + 1);
            let mut b = self.replay.selected(parent, h)?;
            if self.slot == Some(h) {
                b.root[3] ^= 1;
            }
            Some(b)
        }
    }
    let mut w = World::new(19);
    w.edit(B, Equip(C, SLOT)).unwrap();
    w.edit(B, Remove(SLOT)).unwrap();
    w.advance(TIME + 2);
    w.advance(TIME + 3);
    for mismatch in [None, Some(700), Some(701), Some(702)] {
        let provider = Source { replay: &w.history, slot: mismatch, calls: Cell::new(0) };
        let m = Meter::unlimited();
        let view = w.history.inspect_through(&m, w.p.prices().read(), &provider).unwrap();
        let r = describe(&w.state, &w.selected, &view, w.selected.current, C, &m, RATE);
        if mismatch.is_some() {
            assert_eq!(r, Err(Stop::History))
        } else {
            assert!(r.unwrap().restricted);
            assert_eq!(provider.calls.get(), 6);
            assert_eq!(view.lookups.get(), 8);
        }
    }
}

#[test]
fn widest_eligible_declaration_and_first_step_require_their_actual_growth_before_commit() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut d = terms(C);
        // Each referenced work already has its first class in this fixture.
        let works = [A.work, B.work, C.work, D.work];
        d.parents = works.to_vec();
        d.slots = (1..=16).map(|n| (n, works.map(|id| (id, 1)).to_vec())).collect();
        d.steps = vec![Step::TimeFree(TIME - 1), Step::Equip];
        d.steps.extend((1..=6).map(|j| Step::TimeFree(TIME + j)));
        let bytes = d.bytes().unwrap();
        assert_eq!(bytes.len(), 2389);
        let mut r = World::blank(v);
        let class = chain_tx::Op::ClassAdd(Box::new(d.common()));
        let standard = work::handler_bound_bytes_under(&class, &r.p.rules);
        assert_eq!(standard, 746);
        let ordinary_root = r.state.roots();
        let creation = r.create(&d).unwrap();
        let stored = get(&r.state, &C.key(DECL)).unwrap().unwrap();
        assert_eq!(stored.len(), bytes.len() + 252);
        let extra = work::record_size(&C.key(DECL), Some(&stored));
        assert_eq!(creation.bytes, standard + extra);
        assert_eq!(creation.bytes, 3486);
        let mut w = World::blank(v);
        let pos = w.history.cursor;
        let request = Request::New(&bytes);
        assert!(w.launch(request, CREATOR, 9, creation.total - 1, RATE).is_err());
        assert_eq!(w.state.roots(), ordinary_root);
        assert_eq!(w.history.cursor, pos);
        assert!(w.history.writes.is_empty());
        assert!(w.selected.written.is_empty());
        assert_eq!(get(&w.state, &C.key(DECL)), Ok(None));
        assert!(C.edition(&w.state).is_err());
        assert_eq!(w.launch(request, CREATOR, 9, creation.total, RATE), Ok(creation));
        assert_eq!(r.state.roots(), w.state.roots());
        assert_eq!(r.history.writes, w.history.writes);
        let mut e = World::new(v);
        let original = nft_rights::state_bytes(EQUIP).unwrap();
        let first = e.edit(B, Equip(C, SLOT)).unwrap();
        let row = get(&e.state, &B.key(BAG)).unwrap().unwrap();
        let step = get(&e.state, &C.key(MARK)).unwrap().unwrap();
        let vault = work::record_size(&B.key(BAG), Some(&row));
        let marker = work::record_size(&C.key(MARK), Some(&step));
        assert_eq!((row.len(), step.len(), vault, marker), (130, 5, 237, 112));
        assert_eq!((original, first.bytes), (238, 349));
        assert_eq!(first.bytes, vault + marker);
        assert_eq!(first.bytes - original, 111);
        println!("maximum v{v} ordinary={standard} declaration={} growth={} total={} entry={} marker={} equip={} prior={original}",
      bytes.len(),creation.bytes,creation.total,vault,marker,first.bytes);
    }
}

impl World {
    fn estimate(&self, request: Request<'_>, creator: B32, owner: u8) -> Check<(Journal, Roots)> {
        let pos = Position {
            at: self.selected.current,
            before: self.state.roots(),
            transaction: [self.n; 32],
            wallet: wallet(owner),
            principal: creator,
        };
        let intent = request.observation(pos)?;
        let plan = resolve(&self.p, pos.at, creator, owner, self.n, self.p.max_tx_work, |cx| {
            draft(&self.state, &self.selected, &self.history, cx, Reviewed { position: pos, request, intent }, RATE)
        })?;
        assert_eq!(self.state.roots(), pos.before);
        assert_eq!(self.selected.current, pos.at);
        assert_eq!(self.history.cursor, pos.at);
        assert!(!self.selected.used.contains(&pos.transaction));
        Ok((plan.journal, plan.prepared.roots()))
    }
    fn exactly(&mut self, parent: Piece, movement: Movement) -> Journal {
        let r = self.review(parent, movement);
        let request = Request::Edit(&r);
        let (expected, after) = self.estimate(request, ZERO32, 1).unwrap();
        let before = self.state.roots();
        assert!(self.launch(request, ZERO32, 1, expected.total - 1, RATE).is_err());
        assert_eq!(before, self.state.roots());
        let paid = self.launch(request, ZERO32, 1, expected.total, RATE).unwrap();
        assert_eq!(paid, expected);
        assert_eq!(after, self.state.roots());
        assert_eq!(paid.storage.bytes, paid.bytes);
        assert_eq!(paid.storage.work, paid.bytes * u64::from(self.p.state_ru_per_byte));
        paid
    }
    fn pin(&self) -> Boundary {
        let next = self.selected.current;
        assert_eq!(next.ordinal, 0);
        Boundary { height: next.height - 1, next, roots: self.state.roots() }
    }
    fn prints(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.selected.paths.iter().map(|(k, w)| (k.clone(), w.proof.encode())).collect()
    }
    fn install(&mut self, proposed: Recovered) {
        self.state = proposed.state;
        self.selected = proposed.selected;
        self.history = proposed.history;
    }
    fn offer(&mut self, item: Piece) -> B32 {
        crate::money::credit_unbound(&mut self.state, &[2; 20], &self.p.currency_asset, 10_000, 1).unwrap();
        let n = self.n;
        self.sale(item).unwrap();
        chain_tx::ids::object_id(&[n; 32], 0, keys::family::ORDER)
    }
    fn bid(&self, reference: B32, cap: u64) -> Check<Bid> {
        let o = chain_tx::market_ops::OrderFill { order_ref: reference, quantity: 1, limit: 220, ..Default::default() };
        resolve(&self.p, self.selected.current, ZERO32, 2, self.n, cap, |c| {
            reserve_bid(&self.state, &self.selected, &self.history, c, &o, RATE)
        })
    }
    fn cash(&self, n: u8) -> u128 {
        crate::money::balance(&self.state, chain_state::keys::HolderKind::Address, &wallet(n), &self.p.currency_asset)
            .unwrap()
    }
    fn finish(&mut self, bid: Bid) -> Check<crate::handlers::market::FillOutcome> {
        let old = self.selected.current;
        let result = settle_bid(&mut self.state, &self.selected, &self.history, &self.p, bid)?;
        self.history.observe(old, None).unwrap();
        self.selected.current.ordinal += 1;
        self.n += 1;
        Ok(result)
    }
}

#[test]
fn each_new_record_has_a_prewrite_delta_and_an_exact_single_charge() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut w = World::blank(v);
        let data = terms(C).bytes().unwrap();
        let (planned, after) = w.estimate(Request::New(&data), CREATOR, 9).unwrap();
        let record = w.create(&terms(C)).unwrap();
        assert_eq!(record, planned);
        assert_eq!(w.state.roots(), after);
        assert_eq!(record.storage.difference, 351 + data.len() as i64);
        let mut w = World::new(v);
        let a = w.exactly(A, Deposit(B));
        let b = w.exactly(A, Deposit(D));
        assert_eq!((a.storage.difference, b.storage.difference), (-1, -125));
        assert_eq!((a.bytes, b.bytes), (237, 113));
        assert_eq!(w.exactly(A, Withdraw(B)).bytes, 0);
        let c = w.exactly(B, Equip(C, SLOT));
        assert_eq!((c.storage.difference, c.bytes), (111, 349));
        assert_eq!(w.exactly(B, Remove(SLOT)).bytes, 0);
        let second = w.exactly(B, Equip(C, SLOT));
        assert_eq!(second.bytes, 237);
        assert_eq!(second.events.unwrap().step, None);
        let mut both = World::new(v);
        both.exactly(B, Deposit(D));
        let first = both.exactly(B, Equip(C, SLOT));
        assert_eq!(first.bytes, 225);
        assert_eq!(first.storage.difference, -13);
        println!(
            "delta v{v} new={} first={} next={} first-equip={} next-equip={} already-fired={}",
            planned.bytes, a.bytes, b.bytes, c.bytes, first.bytes, second.bytes
        );
    }
}

#[test]
fn return_price_distinguishes_missing_holding_from_missing_owned() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        for legacy in [false, true] {
            let mut w = World::new(v);
            if legacy {
                w.mint(Piece { class: 1, ..B }, 1);
            }
            for serial in 1..=3 {
                w.exactly(A, Deposit(Piece { serial, ..B }));
            }
            let first = w.exactly(A, Withdraw(B));
            assert_eq!(first.bytes, if legacy { 255 } else { 458 });
            assert_eq!(first.storage.baseline, 683);
            assert_eq!(first.historical, 0);
            let next = w.exactly(A, Withdraw(Piece { serial: 2, ..B }));
            assert_eq!(next.bytes, 0);
            println!(
                "differential-exit v{v} prior-owned={legacy} growth={} total={} next={} reserve={}",
                first.bytes,
                first.total,
                next.total,
                return_bound(&w.p, RATE).unwrap()
            );
        }
    }
}

fn frozen_pair(v: u32) -> World {
    let mut w = World::new(v);
    w.edit(B, Equip(C, SLOT)).unwrap();
    w.edit(A, Deposit(B)).unwrap();
    w.advance(TIME + 11);
    w
}

#[test]
fn canonical_state_reopens_from_exact_height_and_independent_reexecution() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut w = frozen_pair(v);
        let replayed = frozen_pair(v);
        let b = w.pin();
        assert_eq!(b, replayed.pin());
        let prior = w.view(C).unwrap();
        let prior_parent = w.view(A).unwrap();
        w.selected.paths.clear();
        w.selected.written.clear();
        w.selected.accepted.clear();
        assert_eq!(w.view(C), Err(Stop::History));
        let disk = w.state.copy_full();
        let rebuilt =
            Recovered::reopen(&disk, b.height, b, replayed.history.clone(), &replayed.history, &replayed.prints())
                .unwrap();
        assert_eq!(rebuilt.selected.used, replayed.selected.used);
        w.install(rebuilt);
        assert_eq!(w.view(C).unwrap(), prior);
        assert_eq!(w.view(A).unwrap(), prior_parent);
        w.exactly(A, Withdraw(B));
        w.exactly(B, Remove(SLOT));
        assert_eq!(w.sale(C), Err(Stop::Bound));
        w.advance(EXPIRE);
        assert_eq!(w.ordinary(C), Ok(()));
    }
}

#[test]
fn absent_replay_reserves_current_owner_return_even_after_retirement() {
    let mut w = frozen_pair(19);
    w.p = profile(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
    w.advance(EXPIRE + 10);
    let b = w.pin();
    let reloaded = Recovered::unavailable(&w.state, b.height, b).unwrap();
    w.install(reloaded);
    assert!(w.ordinary(C).is_err());
    assert!(w.view(A).is_err());
    let q = w.review(A, Withdraw(B));
    assert_eq!(w.launch(Request::Edit(&q), ZERO32, 2, w.p.max_tx_work, RATE), Err(Stop::Custody));
    let a = w.exactly(A, Withdraw(B));
    let c = w.exactly(B, Remove(SLOT));
    for j in [a, c] {
        assert_eq!(j.historical, 0);
        assert!(j.total <= return_bound(&w.p, RATE).unwrap())
    }
    for p in [A, B, C] {
        assert_eq!(p.load(&w.state).unwrap().holder, wallet(1));
    }
    assert_eq!(w.edit(B, Equip(C, SLOT)), Err(Stop::Retirement));
}

#[test]
fn corrupt_paths_incomplete_trees_and_replaced_parents_leave_the_existing_view_intact() {
    let w = frozen_pair(19);
    let b = w.pin();
    let snapshot = w.state.entries().unwrap();
    let complete = w.prints();
    let check = |s: &State, h: u64, at: Boundary, paths: &BTreeMap<Vec<u8>, Vec<u8>>| {
        Recovered::reopen(s, h, at, w.history.clone(), &w.history, paths)
    };
    assert!(check(&w.state, b.height - 1, b, &complete).is_err());
    let mut foreign = b;
    foreign.next.parent[0] ^= 1;
    assert!(check(&w.state, b.height, foreign, &complete).is_err());
    let mut foreign = b;
    foreign.next.ordinal = 1;
    assert!(check(&w.state, b.height, foreign, &complete).is_err());
    let mut foreign = b;
    foreign.roots.1[0] ^= 1;
    assert!(check(&w.state, b.height, foreign, &complete).is_err());
    let held = w.state.witness(&BTreeSet::from([C.key(MARK)]));
    assert_eq!(held.roots(), b.roots);
    assert!(check(&held, b.height, b, &complete).is_err());
    for key in [B.key(DECL), C.key(MARK)] {
        let mut proofs = complete.clone();
        proofs.remove(&key);
        assert!(check(&w.state, b.height, b, &proofs).is_err());
        let mut proofs = complete.clone();
        proofs.get_mut(&key).unwrap()[0] ^= 1;
        assert!(check(&w.state, b.height, b, &proofs).is_err());
    }
    let mut erased = w.state.fork();
    erased.delete(&A.key(BAG)).unwrap();
    assert!(check(&erased, b.height, b, &complete).is_err());
    // A structurally incomplete owner edge cannot be installed even on
    // replay of a synthetic fixture stamped with its own malformed root.
    let broken = Boundary { roots: erased.roots(), ..b };
    assert!(Recovered::unavailable(&erased, b.height, broken).is_err());
    let mut altered = w.state.fork();
    let mut u = C.load(&altered).unwrap();
    u.lock_ref = A.id();
    C.save(&mut altered, &u).unwrap();
    assert!(Recovered::unavailable(&altered, b.height, Boundary { roots: altered.roots(), ..b }).is_err());
    assert_eq!(snapshot, w.state.entries().unwrap());
    assert_eq!(w.pin(), b);
    assert!(check(&w.state, b.height, b, &complete).is_ok());
}

fn ready_order(v: u32, old: bool) -> (World, Piece, B32) {
    let (mut w, item) = if old {
        let mut w = World::blank(v);
        let item = Piece { class: 1, ..C };
        w.mint(item, 1);
        w.advance(TIME + 1);
        (w, item)
    } else {
        let mut w = World::new(v);
        w.edit(B, Equip(C, SLOT)).unwrap();
        w.edit(B, Remove(SLOT)).unwrap();
        assert_eq!(w.sale(C), Err(Stop::Bound));
        w.advance(EXPIRE);
        (w, C)
    };
    let order = w.offer(item);
    (w, item, order)
}

#[test]
fn legacy_and_timed_return_both_use_the_ordinary_numbered_settlement() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        for legacy in [false, true] {
            let (mut w, item, id) = ready_order(v, legacy);
            let before = w.state.roots();
            assert_eq!(w.cash(2), 10_000);
            let bid = w.bid(id, w.p.max_tx_work).unwrap();
            let prior = bid.prior;
            assert_eq!(prior.item, item);
            assert_eq!(prior.maker, wallet(1));
            assert!(prior.work > 0);
            assert_eq!(w.state.roots(), before);
            assert_eq!(w.cash(2), 10_000);
            let f = w.finish(bid).unwrap();
            assert_eq!((f.order, f.price, f.back, f.units), (id, 200, 20, 1));
            assert_eq!(item.load(&w.state).unwrap().holder, wallet(2));
            assert_eq!(w.cash(2), 9_800);
            assert!(get(&w.state, &keys::fill_list()).unwrap().is_none());
            assert!(w.bid(id, w.p.max_tx_work).is_err());
            println!(
                "handover v{v} legacy={legacy} reads={} historical={} guard={} seller=1 buyer=2 price={} refund={}",
                prior.reads, prior.history, prior.work, f.price, f.back
            );
        }
    }
}

#[test]
fn an_unavailable_sighting_between_reservation_and_clearing_cannot_spend_the_bid() {
    let (mut w, item, id) = ready_order(19, false);
    let before = w.state.roots();
    let original = item.load(&w.state).unwrap();
    let bid = w.bid(id, w.p.max_tx_work).unwrap();
    let key = C.key(MARK);
    let page = w.selected.paths.remove(&key).unwrap();
    assert_eq!(w.finish(bid).unwrap_err(), Stop::History);
    assert_eq!(w.state.roots(), before);
    assert_eq!(w.cash(2), 10_000);
    assert_eq!(item.load(&w.state).unwrap(), original);
    assert!(w.bid(id, w.p.max_tx_work).is_err());
    w.selected.paths.insert(key, page);
    let bid = w.bid(id, w.p.max_tx_work).unwrap();
    let signal = w.history.complete;
    w.history.complete = false;
    assert_eq!(w.finish(bid).unwrap_err(), Stop::History);
    assert_eq!(w.state.roots(), before);
    w.history.complete = signal;
    let saved = w.bid(id, w.p.max_tx_work).unwrap();
    w.finish(saved).unwrap();
    assert_eq!(w.cash(2), 9_800);
}

#[test]
fn a_stale_seller_lock_or_changed_state_requires_new_market_review() {
    let (mut w, item, id) = ready_order(19, false);
    let original = w.state.roots();
    let bid = w.bid(id, w.p.max_tx_work).unwrap();
    let review = bid.prior;
    assert!(w.bid(id, review.work).is_err());
    let mut u = item.load(&w.state).unwrap();
    u.lock_ref = [22; 32];
    item.save(&mut w.state, &u).unwrap();
    let touched = w.state.roots();
    assert_eq!(w.finish(bid).unwrap_err(), Stop::Stale);
    assert!(w.bid(id, w.p.max_tx_work).is_err());
    assert_eq!(w.state.roots(), touched);
    assert_eq!(w.cash(2), 10_000);
    u.lock_ref = id;
    item.save(&mut w.state, &u).unwrap();
    assert_eq!(w.state.roots(), original);
    let stale = w.bid(id, w.p.max_tx_work).unwrap();
    w.advance(EXPIRE + 1);
    assert_eq!(w.finish(stale).unwrap_err(), Stop::Stale);
    assert_eq!(w.state.roots(), original);
    assert_eq!(w.cash(2), 10_000);
    let clean = w.bid(id, w.p.max_tx_work).unwrap();
    w.finish(clean).unwrap();
    assert_eq!(item.load(&w.state).unwrap().holder, wallet(2));
}

mod selected;
