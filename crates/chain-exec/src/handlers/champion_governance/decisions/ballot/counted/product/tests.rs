// State and native fee settlement in isolation. Test data supplies the
// authorized action, clock, lane initialization and physical close cut.
// Nothing here adds a transaction selector or produces a signature.
use super::*;
use crate::{
    consensus::RosterLists,
    meter::Meter,
    params::Params,
    tdh::HeldLists,
    typed::{AddressBinding, FeeShares},
    Block, EntryOrdinal, Signer,
};
use chain_state::{state::StateView, State};
use chain_tx::{
    champions::DAY_MS,
    envelope::{Admitted, SignedTx},
    header::TxHeader,
    ids,
    ops::{Op, ProfileReplace},
    rules::Rules,
    versions,
};
const OWNER: B32 = [77; 32];
const PAYER: B32 = [78; 32];
const CUT: B32 = [126; 32];
const FUNDS: u128 = 100_000_000_000_000_000_000;
const RU: u128 = 1_600_000_000_000;
const LOCAL: u64 = 9_000;
const BASE: u64 = 30_000;
const READ: u64 = 3_700;
const SETUP: u64 = 7 * READ;
const START: u64 = 20_800 * DAY_MS;

struct Example {
    d: Domain,
    p: Plan,
    rate: Tariff,
    params: Params,
    base: u64,
    rosters: Box<dyn RosterLists>,
    upper: u64,
    lane_ru: u64,
    fee_ru: u128,
    tip_ru: u128,
}
impl Authority for Example {
    fn placement(&self, _: &dyn StateWrite, cx: &Cx<'_>) -> Result<(B32, u64), Fail> {
        Ok(([33; 32], slot(cx, cx.block.time_ms)?))
    }
    fn authorize(&self, _: &dyn StateWrite, _: &Cx<'_>, d: &Domain, p: &Plan, r: Tariff) -> Result<Coverage, Fail> {
        require(self.d == *d && self.p == *p && self.rate == r, codes::FIELD_RULE)?;
        let width = u64::from(self.params.slot_ms);
        Ok(Coverage {
            issuance_limit: self.upper,
            lane_ru: self.lane_ru,
            starts_ms: (self.base + 7) * width,
            ends_ms: (self.base + 22) * width,
            request_deadline_ms: (self.base + 20) * width,
        })
    }
    fn eligible(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &Domain, who: &B32) -> Result<(), Fail> {
        require(*who == OWNER, codes::NOT_AUTHORIZED_FOR_OBJECT)
    }
}

fn example() -> (State, Example) {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=19 {
        r.version = n;
        r.define(versions::definition(n).unwrap());
        if let Some(params) = versions::entry_params(n) {
            r.apply_params(&params).unwrap();
        }
    }
    let params = Params::lone(r);
    let width = u64::from(params.slot_ms);
    let base = START.div_ceil(width);
    example_on(params, base)
}

fn example_on(params: Params, base: u64) -> (State, Example) {
    let width = u64::from(params.slot_ms);
    let mut s = State::new();
    let fy = [OWNER, PAYER];
    let rosters = Box::new(crate::handlers::champion_governance::roster::fixture(&mut s, 20_800, &fy));
    for who in fy {
        let anchor = [who[0]; 20];
        typed::put(
            &mut s,
            &keys::principal(&who),
            &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&anchor),
            &AddressBinding { principal_id: who, via: 1, ..Default::default() },
        )
        .unwrap();
        numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &who, 1).unwrap();
        money::credit(&mut s, HolderKind::Principal, &who, &params.currency_asset, FUNDS).unwrap();
    }
    let rate = Tariff { per_ru: RU, page: 100_000, pair: 30_000, lookup_limit: 500_000, empty: 10_000, finish: 90_000 };
    let mut p = Plan {
        owner: OWNER,
        asset: params.currency_asset,
        allocation: [41; 32],
        bound: 3,
        pairs: 1,
        per_page: 100_000 * RU,
        per_pair: 530_000 * RU,
        empty: 10_000 * RU,
        finish: 90_000 * RU,
        close_slot: base + 8,
        per_slot: 1,
        session_start: base + 7,
        cutoff: base + 20,
        proof_slots: 1,
        signing_slots: 1,
    };
    let tail = base + 1;
    lane::index::seed(&mut s, &params.network_id, tail).unwrap();
    p.allocation = lane::allocation(&params.network_id, &p, tail).unwrap();
    let d = Domain {
        network: params.network_id,
        binding: Binding {
            champion: [9; 32],
            version: 1,
            source: [10; 32],
            op: lifecycle::ACT,
            opens: width * base,
            closes: width * (p.close_slot - 1),
            expires: width * (p.cutoff + 1),
        },
        action: [21; 32],
        policy: [22; 32],
        plan: p.commitment(),
        kind: 1,
        mode: 3,
        quorum_bps: 500,
        ranked: vec![[35; 32], [34; 32]],
    };
    (s, Example { d, p, rate, params, base, rosters, upper: 3, lane_ru: 720_000, fee_ru: RU, tip_ru: 0 })
}

impl Example {
    fn id(&self) -> B32 {
        digest(&self.d).unwrap()
    }
    fn vault(&self) -> B32 {
        vault(&self.d.network, &self.id())
    }
    fn balance(&self, s: &State, who: B32) -> u128 {
        money::balance(s, HolderKind::Principal, &who, &self.p.asset).unwrap()
    }
    fn locked(&self, s: &State) -> u128 {
        money::balance(s, HolderKind::System, &self.vault(), &self.p.asset).unwrap()
    }
    fn pool(&self, s: &State) -> u128 {
        let pool = money::balance(s, HolderKind::System, &fees::fee_pool(), &self.p.asset).unwrap();
        let shares = typed::get::<FeeShares, _>(s, &keys::fee_shares()).unwrap();
        assert_eq!(shares.unassigned, pool);
        pool
    }
    fn total(&self, s: &State) -> u128 {
        self.pool(s) + self.locked(s) + self.balance(s, OWNER) + self.balance(s, PAYER)
    }

    // A stand-alone Section 6 harness using the ordinary profile price
    // fixture. The operation itself is never dispatched. No signature,
    // nonce, live admission or terminal action receipt is assumed.
    fn run<T>(
        &self,
        s: &mut State,
        who: B32,
        offset: u64,
        paid: bool,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<T, Fail>,
    ) -> Result<T, Fail> {
        let height = self.base + offset;
        let time_ms = height * u64::from(self.params.slot_ms);
        let block = Block { height, time_ms };
        self.execute(s, who, block, paid, 1_000_000, f)
    }

    fn execute<T>(
        &self,
        s: &mut State,
        who: B32,
        block: Block,
        paid: bool,
        max_work: u64,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<T, Fail>,
    ) -> Result<T, Fail> {
        let time_ms = block.time_ms;
        let address = [who[0]; 20];
        let signer = Signer::Wallet { address };
        let header = TxHeader {
            principal: who,
            key_type: 1,
            key_id: address_word(&address),
            rule_version: self.params.rules.version,
            fee_mode: 3,
            max_work,
            tip_per_ru: self.tip_ru,
            max_fee: 10_000_000_000_000_000_000,
            expires_at: time_ms + 1_000,
            ..Default::default()
        };
        let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![1; 36] });
        let tx = SignedTx {
            network_id: self.d.network,
            header,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let a = Admitted { tx, op, tx_id: [42; 32], size: 1049 };
        let rules = fees::FeeRules::v1();
        let b = fees::BlockFees {
            fee_rules: &rules,
            base_fees: rules
                .first_base_fees()
                .into_iter()
                .map(|(id, fee)| (id, if id == 2 { self.fee_ru } else { fee }))
                .collect(),
            ru_so_far: 0,
            proposer: ([45; 32], [46; 32]),
        };
        let step = fees::FeeStep::new(&b, false, &self.params.rules);
        let meter = Meter::new(a.tx.header.max_work, 0, 50);
        let mut outer = Overlay::new(&*s);
        if paid {
            fees::cover(&outer, &a, &step, 0, time_ms)?;
            fees::take_reserve(&mut outer, &a, &step, &self.params.currency_asset)?;
            meter.add(BASE)?;
        }
        let cx = Cx {
            header: &a.tx.header,
            tx_id: &a.tx_id,
            signer: &signer,
            block: &block,
            params: &self.params,
            tdh: &HeldLists::new(),
            rosters: self.rosters.as_ref(),
            meter: &meter,
            fee: paid.then_some(&step),
            entry_ordinal: &EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut inner = Overlay::new(&outer);
        let answer = f(&mut inner, &cx);
        let code = match &answer {
            Ok(_) => codes::OK,
            Err(Fail::Rule(e)) => e.code,
            Err(Fail::Stop(_)) => return answer,
        };
        let changes = inner.into_diff();
        if answer.is_ok() {
            outer.absorb(changes);
        }
        if paid {
            let settlement = fees::pay(&mut outer, &a, &step, meter.ru_used(), code, time_ms)?;
            assert_eq!(
                settlement.charge,
                u128::from(meter.ru_used()) * (self.fee_ru + self.tip_ru) + 1049 * 160_000_000_000_000
            );
            assert_eq!(settlement.charge + settlement.refund, step.terms().unwrap().reserve());
        }
        let diff = outer.into_diff();
        s.apply(&diff).unwrap();
        answer
    }
    fn open(&self, s: &mut State) {
        let id = self.run(s, OWNER, 0, true, |s, cx| open(s, cx, self, &self.d, &self.p, self.rate)).unwrap();
        assert_eq!(id, self.id());
    }
    fn vote(&self, s: &mut State) {
        let body = Value::Struct(vec![Value::b32(&self.id()), Value::Uint(2)]);
        self.run(s, OWNER, 1, true, |s, cx| vote(s, cx, self, &self.d, &self.p, self.rate, &body)).unwrap();
    }
    fn count(
        &self,
        s: &mut State,
        frozen: &State,
        offset: u64,
        paid: bool,
        expected: Expected,
        (lookup, empty): (u64, bool),
    ) -> Result<Progress, Fail> {
        self.run(s, PAYER, offset, paid, |s, cx| {
            let cut = Ledger::on(frozen, &self.d, &self.id())?;
            cx.meter.add(SETUP)?;
            let view = View { meter: cx.meter, lookup, empty };
            if paid {
                let worker = Worker { electorate: &view, funding: self.p, rate: self.rate, origin: Origin::Volunteer };
                cut.advance(s, cx, expected, &worker)
            } else {
                due(s, cx, &view, &cut, self.p, self.rate, expected.index)
            }
        })
    }
}
struct View<'a> {
    meter: &'a Meter,
    lookup: u64,
    empty: bool,
}
impl Electorate for View<'_> {
    fn cut(&self) -> B32 {
        CUT
    }
    fn meter(&self) -> &Meter {
        self.meter
    }
    fn setup_ru(&self) -> u64 {
        SETUP
    }
    fn weight(&self, _: &Ledger<'_>, cut: &B32, who: &B32) -> Result<Option<u128>, Fail> {
        assert_eq!(*cut, CUT);
        self.meter.add(self.lookup)?;
        Ok((!self.empty && *who == OWNER).then_some(20))
    }
}

#[test]
fn opening_locks_the_complete_quote_and_preserves_supply() {
    let (mut s, x) = example();
    assert_eq!(x.total(&s), 2 * FUNDS);
    x.open(&mut s);
    let locked = x.p.required().unwrap();
    assert_eq!(locked, (3 * 630_000 + 90_000) * RU);
    assert_eq!(x.locked(&s), locked);
    assert_eq!(x.balance(&s, OWNER) + locked + x.pool(&s), FUNDS);
    assert_eq!(x.total(&s), 2 * FUNDS);
    assert_eq!(Ledger::on(&s, &x.d, &x.id()).unwrap().counts(), (2, 0));
    let row = Cursor::read(&s, &x.d, &x.id()).unwrap();
    assert_eq!(row.outcome, Decision::Pending);
    assert_eq!(row.tally.counts(), (0, 0));
    let retry = x.run(&mut s, OWNER, 0, true, |s, cx| open(s, cx, &x, &x.d, &x.p, x.rate));
    assert!(retry.is_err());
    assert_eq!(x.locked(&s), locked);
    assert_eq!(x.total(&s), 2 * FUNDS);
}

#[test]
fn one_short_after_fee_reservation_leaves_the_lane_and_binding_free() {
    let (mut s, x) = example();
    let reserve = 1049 * 160_000_000_000_000 + RU * 1_000_000;
    let excess = FUNDS - (x.p.required().unwrap() + reserve - 1);
    money::debit(&mut s, HolderKind::Principal, &OWNER, &x.p.asset, excess).unwrap();
    let failure = x.run(&mut s, OWNER, 0, true, |s, cx| open(s, cx, &x, &x.d, &x.p, x.rate));
    assert!(matches!(failure,Err(Fail::Rule(r)) if r.code==codes::LIMIT));
    assert!(binding(&s, &x.id()).unwrap().is_none());
    assert!(s.get(&pending(&x.id())).unwrap().is_none());
    assert_eq!(x.locked(&s), 0);
    assert_eq!(x.total(&s), 2 * FUNDS - excess);
    let paid = x.pool(&s);
    money::credit(&mut s, HolderKind::Principal, &OWNER, &x.p.asset, paid + 1).unwrap();
    x.open(&mut s);
    assert_eq!(x.locked(&s), x.p.required().unwrap());
}

#[test]
fn a_different_owner_or_profile_cannot_charge_the_count() {
    let (mut s, x) = example();
    let other = x.run(&mut s, PAYER, 0, true, |s, cx| open(s, cx, &x, &x.d, &x.p, x.rate));
    assert!(other.is_err());
    let mut changed = x.rate;
    changed.lookup_limit += 1;
    let stale = x.run(&mut s, OWNER, 0, true, |s, cx| open(s, cx, &x, &x.d, &x.p, changed));
    assert!(stale.is_err());
    assert_eq!(x.locked(&s), 0);
    assert_eq!(x.total(&s), 2 * FUNDS);
    assert!(x.rate.terms(&x.p, 719_999).is_err());
    assert!(x.rate.terms(&x.p, 720_000).is_ok());
    assert!(changed.terms(&x.p, 2_000_000).is_err());
    x.open(&mut s);
    assert!(check_book(&s, &x.id(), &x.d, &x.p, changed).is_err());
}

#[test]
fn a_volunteer_cannot_choose_portions_or_access_the_fallback_balance() {
    let (mut s, x) = example();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let lock = x.locked(&s);
    let payer = x.balance(&s, PAYER);
    let stale = Expected { index: 1, ..first };
    assert!(x.count(&mut s, &frozen, 8, true, stale, (LOCAL, false)).is_err());
    let wrong = Expected { cut: [90; 32], ..first };
    assert!(x.count(&mut s, &frozen, 8, true, wrong, (LOCAL, false)).is_err());
    assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap().expected, first);
    assert!(x.balance(&s, PAYER) < payer);
    assert_eq!(x.locked(&s), lock);
    let pre = x.balance(&s, PAYER);
    let next = x.count(&mut s, &frozen, 8, true, first, (LOCAL, false)).unwrap();
    let volunteered = pre - x.balance(&s, PAYER);
    let cost = BASE + 100_000 + 30_000 + LOCAL;
    assert_eq!(volunteered, u128::from(cost) * RU + 1049 * 160_000_000_000_000);
    assert_eq!(x.locked(&s), lock);
    assert_eq!(next.observed, 1);
    assert!(!next.finished);
    assert!(x.count(&mut s, &frozen, 8, true, first, (LOCAL, false)).is_err());
    assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap(), next);
    assert_eq!(x.locked(&s), lock);
    assert_eq!(x.total(&s), 2 * FUNDS);
}

#[test]
fn mixed_payers_cannot_bill_an_advanced_page_twice_or_redirect_the_refund() {
    let (mut s, x) = example();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let before = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let next = x.count(&mut s, &frozen, 8, true, before, (LOCAL, false)).unwrap();
    let payer = x.balance(&s, PAYER);
    let owner = x.balance(&s, OWNER);
    let pool = x.pool(&s);
    let locked = x.locked(&s);
    assert_eq!(x.count(&mut s, &frozen, 8, false, before, (LOCAL, false)).unwrap(), next);
    assert_eq!(x.pool(&s), pool);
    assert_eq!(x.locked(&s), locked);
    let end = x.count(&mut s, &frozen, 9, false, next.expected, (LOCAL, false)).unwrap();
    assert!(end.finished);
    assert_eq!((end.expected.index, end.observed), (2, 1));
    let row = Cursor::read(&s, &x.d, &x.id()).unwrap();
    assert_eq!(row.outcome, Decision::Winner(x.d.ranked[1]));
    let spent = u128::from(100_000 + 30_000 + 90_000 + LOCAL) * RU;
    assert_eq!(row.spent, spent);
    assert_eq!(x.pool(&s), pool + spent);
    assert_eq!(x.balance(&s, OWNER), owner + locked - spent);
    assert_eq!(x.balance(&s, PAYER), payer);
    assert_eq!(x.locked(&s), 0);
    assert_eq!(x.total(&s), 2 * FUNDS);
    let roots = s.roots();
    assert_eq!(x.count(&mut s, &frozen, 9, false, next.expected, (LOCAL, false)).unwrap(), end);
    assert_eq!(x.count(&mut s, &frozen, 10, false, end.expected, (LOCAL, false)).unwrap(), end);
    assert_eq!(roots, s.roots());
}

#[test]
fn fallback_cannot_skip_a_missed_portion_or_a_failed_lookup() {
    let (mut s, x) = example();
    x.open(&mut s);
    let frozen = s.fork();
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let roots = s.roots();
    assert!(x.count(&mut s, &frozen, 7, false, first, (LOCAL, false)).is_err());
    assert!(x.count(&mut s, &frozen, 9, false, Expected { index: 1, ..first }, (LOCAL, false),).is_err());
    assert!(x.count(&mut s, &frozen, 8, false, first, (x.rate.lookup_limit + 1, false),).is_err());
    assert_eq!(s.roots(), roots);
    let next = x.count(&mut s, &frozen, 8, false, first, (x.rate.lookup_limit, false)).unwrap();
    assert_eq!(x.locked(&s), x.p.required().unwrap() - x.p.per_page - x.p.per_pair);
    let final_result = x.count(&mut s, &frozen, 9, false, next.expected, (LOCAL, false)).unwrap();
    assert!(final_result.finished);
    assert_eq!(Cursor::read(&s, &x.d, &x.id()).unwrap().outcome, Decision::Winner(x.d.ranked[0]));
    assert_eq!(x.total(&s), 2 * FUNDS);
}

#[test]
fn empty_close_is_terminal_without_a_payment_and_returns_unused_reserve() {
    let (mut s, x) = example();
    x.open(&mut s);
    x.vote(&mut s);
    let original = x.locked(&s);
    let owner = x.balance(&s, OWNER);
    let frozen = s.fork();
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let next = x.count(&mut s, &frozen, 8, true, first, (LOCAL, true)).unwrap();
    let complete = x.count(&mut s, &frozen, 9, true, next.expected, (LOCAL, true)).unwrap();
    assert!(complete.finished);
    assert_eq!(complete.observed, 1);
    assert_eq!(Cursor::read(&s, &x.d, &x.id()).unwrap().outcome, Decision::Empty);
    assert_eq!(x.locked(&s), 0);
    assert_eq!(x.balance(&s, OWNER), owner + original);
    assert_eq!(x.total(&s), 2 * FUNDS);
}

#[test]
fn cursor_deletion_or_cut_substitution_never_opens_a_fresh_vote() {
    let (mut s, x) = example();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let next = x.count(&mut s, &frozen, 8, true, first, (LOCAL, false)).unwrap();
    assert!(checkpoint(&s, &x.d, &[90; 32]).is_err());
    let mut absent = s.fork();
    absent.delete(&subkey(&x.id(), 2)).unwrap();
    assert!(checkpoint(&absent, &x.d, &CUT).is_err());
    let mut truncated = s.fork();
    let mut raw = truncated.get(&subkey(&x.id(), 2)).unwrap().unwrap();
    raw.pop();
    truncated.set(&subkey(&x.id(), 2), raw).unwrap();
    assert!(checkpoint(&truncated, &x.d, &CUT).is_err());
    assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap(), next);
    assert_eq!(x.total(&s), 2 * FUNDS);
}

#[test]
fn dynamic_issuance_or_prior_duties_can_invalidate_a_fully_funded_plan() {
    for (upper, lane_ru) in [(4, 720_000), (1, 720_000), (3, 719_999)] {
        let (mut s, mut x) = example();
        x.upper = upper;
        x.lane_ru = lane_ru;
        let result = x.run(&mut s, OWNER, 0, true, |s, cx| open(s, cx, &x, &x.d, &x.p, x.rate));
        assert!(matches!(result,Err(Fail::Rule(r)) if r.code==codes::LIMIT));
        assert_eq!(x.locked(&s), 0);
        assert!(binding(&s, &x.id()).unwrap().is_none());
        assert_eq!(x.total(&s), 2 * FUNDS);
        x.upper = 3;
        x.lane_ru = 720_000;
        x.open(&mut s);
    }
}

#[test]
fn a_second_ballot_cannot_consume_an_already_reserved_interval() {
    let (mut s, mut x) = example();
    x.open(&mut s);
    let first = x.id();
    let escrow = x.vault();
    let locked = x.locked(&s);
    x.d.action = [88; 32];
    assert_ne!(x.id(), first);
    let result = x.run(&mut s, OWNER, 0, true, |s, cx| open(s, cx, &x, &x.d, &x.p, x.rate));
    assert!(result.is_err());
    assert_eq!(money::balance(&s, HolderKind::System, &escrow, &x.p.asset).unwrap(), locked);
    assert_eq!(x.locked(&s), 0);
    assert!(binding(&s, &x.id()).unwrap().is_none());
    assert!(binding(&s, &first).unwrap().is_some());
}

#[test]
fn a_paid_page_and_reserved_finish_share_one_authenticated_electorate() {
    use super::super::membership::{conflict_key, ClosePolicy, Direction, Membership, Proof};
    use crate::{
        tdh::TdhLeaf,
        typed::{BoundAt, Group, GroupDef, Meta},
    };
    use chain_tx::wave_ops::{group, origin, Member};
    let (mut s, mut x) = example();
    let policy = ClosePolicy { terms: [81; 32], exclude_shared: false, exclude_champions: false };
    x.d.policy = policy.commitment();
    let group_id = [82; 32];
    let mut leaves = Vec::new();
    for id in [OWNER, PAYER] {
        let address = [id[0]; 20];
        let key = keys::principal(&id);
        let mut p: Principal = typed::get(&s, &key).unwrap();
        p.wallets = 1;
        p.created_height = 1;
        typed::put(&mut s, &key, &p).unwrap();
        typed::put(&mut s, &keys::bound_at(&id, 0), &BoundAt { address }).unwrap();
        leaves.push(TdhLeaf { wallet: address, cid: OWNER, wallet_tdh: 15, wallet_count: 2, identity_tdh: 20 });
    }
    let mut lists = HeldLists::new();
    lists.insert(20_800, leaves, vec![]).unwrap();
    let day = lists.roots(20_800).unwrap();
    typed::put(&mut s, &keys::tdh_day(day.day), &day.tdh_day()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day.day }).unwrap();
    let group = Group { version: 1, controller: OWNER, visibility: 1, active_from: 10, origin: origin::NATIVE };
    let def = GroupDef {
        predicate_mode: group::ALL_CLAUSES,
        excludes: vec![Member { kind: group::PRINCIPAL, value: PAYER }],
        ..Default::default()
    };
    typed::put(&mut s, &keys::group(&group_id), &group).unwrap();
    typed::put(&mut s, &keys::group_def(&group_id, 1), &def).unwrap();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let (app, registration) = frozen.roots();
    let mut proof = Proof {
        policy,
        network: x.d.network,
        profile: [83; 32],
        rules: 19,
        read_ru: READ,
        vote: x.id(),
        parent: [84; 32],
        parent_height: x.base + 6,
        parent_ms: x.d.binding.closes - u64::from(x.params.slot_ms),
        crossing_height: x.base + 7,
        crossing_ms: x.d.binding.closes,
        direction: Direction::Parent,
        closes: x.d.binding.closes,
        app,
        registration,
        group: group_id,
        version: 1,
        day: day.day,
        wallet_root: day.wallet_root,
        wallet_count: day.wallet_count,
        conflicts: ZERO32,
    };
    let mut conflicts = State::new();
    for id in [OWNER, PAYER] {
        let mut value = tag(PENDING).to_vec();
        value.push(0);
        conflicts.set(&conflict_key(&proof.context(), &id), value).unwrap();
    }
    proof.conflicts = conflicts.roots().0;
    let cut = proof.commitment();
    let first = checkpoint(&s, &x.d, &cut).unwrap().expected;
    let lock = x.locked(&s);
    let owner = x.balance(&s, OWNER);
    let payer = x.balance(&s, PAYER);
    let pool = x.pool(&s);
    // Excluded from the vote, the payer can still advance the count.
    let next = x
        .run(&mut s, PAYER, 8, true, |s, cx| {
            let view = Membership::new(&x.d, &cut, proof, &frozen, &lists, &conflicts, cx.meter)?;
            volunteer(s, cx, &view, x.p, x.rate, first)
        })
        .unwrap();
    assert_eq!(next.observed, 1);
    assert_eq!(next.expected.index, 1);
    assert!(!next.finished);
    assert_eq!(x.locked(&s), lock);
    let paid = payer - x.balance(&s, PAYER);
    assert!(paid > 0);
    assert_eq!(x.pool(&s), pool + paid);
    let probe = Meter::unlimited();
    assert!(Membership::new(&x.d, &cut, proof, &s, &lists, &conflicts, &probe).is_err());
    assert_eq!(checkpoint(&s, &x.d, &cut).unwrap(), next);
    let end = x
        .run(&mut s, OWNER, 9, false, |s, cx| {
            let view = Membership::new(&x.d, &cut, proof, &frozen, &lists, &conflicts, cx.meter)?;
            fallback(s, cx, &view, x.p, x.rate, 1)
        })
        .unwrap();
    assert!(end.finished);
    assert_eq!(end.observed, 1);
    let row = Cursor::read(&s, &x.d, &x.id()).unwrap();
    assert_eq!(row.outcome, Decision::Winner(x.d.ranked[1]));
    assert_eq!(row.tally.counts(), (2, 1));
    assert!(row.spent > 0 && row.spent < lock);
    assert_eq!(x.balance(&s, PAYER), payer - paid);
    assert_eq!(x.balance(&s, OWNER), owner + lock - row.spent);
    assert_eq!(x.pool(&s), pool + paid + row.spent);
    assert_eq!(x.locked(&s), 0);
    assert_eq!(x.total(&s), 2 * FUNDS);
    assert_eq!(frozen.roots(), (app, registration));
}

pub(super) fn with_completed<T>(
    f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>, &Domain, &Plan, Tariff, &Ledger<'_>, B32) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let (mut s, x) = example();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let before = checkpoint(&s, &x.d, &CUT)?.expected;
    let next = x.count(&mut s, &frozen, 8, true, before, (LOCAL, false))?;
    let end = x.count(&mut s, &frozen, 9, false, next.expected, (LOCAL, false))?;
    assert!(end.finished);
    assert_eq!((end.expected.index, end.observed), (2, 1));
    let row = Cursor::read(&s, &x.d, &x.id())?;
    assert_eq!(row.outcome, Decision::Winner(x.d.ranked[1]));
    let ledger = Ledger::on(&frozen, &x.d, &x.id())?;
    assert_eq!(ledger.counts(), (2, 1));
    x.run(&mut s, PAYER, 12, false, |s, cx| f(s, cx, &x.d, &x.p, x.rate, &ledger, CUT))
}

mod funding_gate;

mod cross_check;
mod ordinary_price;

pub(super) mod ordinary_pages;

mod signed_members;
