//! Both creators sign the finished composition. A third person holds the
//! ingredients and runs the recipe, once on either side of its daily limit.
use super::*;
use chain_exec::{
    handlers::beyond::{draft_commitment, roles::records as rec},
    typed::NftClass,
};
use chain_state::records;
use chain_tx::{beyond::authority, codes, nft_rights as rights, ops::code};

pub(crate) const CASE: Case = Case {
    name: "COMPOSING",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[7, 13, 18, 26, 28, 31, 35, 2888],
    durable: &[10, 15, 21, 27, 30, 32, 38, 2890],
    blocks: 283,
    requests: run,
};

fn request(life: &mut Story<'_>, i: u8, op: (u16, u16), body: Value, rc: u16) -> B32 {
    let order = transaction(&life.chain, life.next(), i, person(i), op, body, rc);
    life.submit_signed(order, person(i), (0, 0))
}

fn current(life: &Story<'_>, id: B32) -> Work {
    typed::get(&life.chain.state, &keys::work(&id)).unwrap()
}

fn digest(life: &Story<'_>, id: B32) -> B32 {
    draft_commitment(&life.chain.state, &id).unwrap()
}

fn approve(life: &mut Story<'_>, i: u8, id: B32, hash: B32, rc: u16) {
    let data = S(vec![b(id), b(MANIFEST), N(1), N(floor::ALWAYS_RECORDED.into()), N(accept::ACCEPT.into()), b(hash)]);
    request(life, i, (code::CREATOR_ACCEPT, 2), data, rc);
}

fn draft(life: &mut Story<'_>, dual: bool, features: u128) -> B32 {
    let Op::WorkCreate(mut data) = work(addr(1)) else { unreachable!() };
    data.mutability = mutability::FROZEN;
    if dual {
        data.creators.push(person(2));
    }
    let mut f = data.to_fields();
    f[11] = L([1, 2, 12].into_iter().map(|p| S(vec![N(p), N(1), N(1), N(0)])).collect());
    f.extend([N(8), N(features), L(vec![])]);
    let tx = request(life, 1, (code::WORK_CREATE, 2), S(f), 0);
    object_id(&tx, 0, chain_tx::ids::kind::WORK)
}

fn ingredient(life: &mut Story<'_>, pooled: bool) -> B32 {
    let id = draft(life, false, 0x37ff);
    let mut f = Story::extended(id);
    if pooled {
        f[9] = N(numbering::NONE.into());
    }
    request(life, 1, (code::CLASS_ADD, 3), S(f), 0);
    approve(life, 1, id, digest(life, id), 0);
    let S(mut fields) = mint(id, 1, addr(3), 3).to_value() else { unreachable!() };
    fields.push(authority::empty());
    request(life, 1, (code::NFT_MINT, 2), S(fields), 0);
    assert_eq!(holding(life, id).quantity, 3);
    id
}

fn slots(source: B32, class_index: u128) -> Value {
    L(vec![S(vec![N(3), L(vec![S(vec![b(source), N(class_index)])])])])
}

fn recipe_class(id: B32) -> Vec<Value> {
    let mut class = Story::extended(id);
    class[3] = N(supply::RECIPE.into());
    class[11] = N(sale::RECIPE.into());
    class
}

fn compose(life: &mut Story<'_>, pooled: B32, numbered: B32) -> B32 {
    let id = draft(life, true, 0x37ff);
    let mut class = recipe_class(id);
    class[52] = N(DAY.into());
    class[53] = N(1);
    request(life, 1, (code::CLASS_ADD, 3), S(class), 0);
    let original = digest(life, id);
    approve(life, 2, id, original, 0);
    let compose = |n| S(vec![b(id), slots(pooled, n), N(200)]);
    request(life, 2, (rights::COMPOSE, 1), compose(1), codes::NOT_AUTHORIZED_FOR_OBJECT);
    request(life, 1, (rights::COMPOSE, 1), compose(2), codes::NOT_FOUND);
    assert_eq!(current(life, id).accepted, 2);
    assert_eq!(digest(life, id), original);
    assert!(!records::exists(&life.chain.state, &keys::compose(&id)).unwrap());
    request(life, 1, (rights::COMPOSE, 1), compose(1), 0);
    let composed = digest(life, id);
    assert_ne!(composed, original);
    assert_eq!(current(life, id).accepted, 0);
    approve(life, 1, id, original, codes::STALE_VERSION);
    approve(life, 1, id, composed, 0);

    let sources = |parent| L(vec![S(vec![N(2), b(parent)])]);
    let cite = |parent| S(vec![b(id), sources(parent)]);
    request(life, 2, (rights::CITE, 1), cite(numbered), codes::NOT_AUTHORIZED_FOR_OBJECT);
    request(life, 1, (rights::CITE, 1), cite([0x81; 32]), codes::NOT_FOUND);
    assert_eq!(current(life, id).accepted, 1);
    assert_eq!(digest(life, id), composed);
    assert!(!records::exists(&life.chain.state, &keys::citations(&id)).unwrap());
    request(life, 1, (rights::CITE, 1), cite(numbered), 0);
    let cited = digest(life, id);
    assert_ne!(cited, composed);
    assert_eq!(current(life, id).accepted, 0);
    approve(life, 2, id, composed, codes::STALE_VERSION);
    approve(life, 2, id, cited, 0);
    assert_eq!(current(life, id).status, Work::DRAFT);
    approve(life, 1, id, cited, 0);
    assert_eq!(current(life, id).status, Work::OPEN);
    request(life, 1, (rights::COMPOSE, 1), compose(1), codes::WORK_NOT_OPEN);
    request(life, 1, (rights::CITE, 1), cite(numbered), codes::WORK_NOT_OPEN);
    assert_eq!(records::read(&life.chain.state, &keys::compose(&id)).unwrap(), vec![N(200), N(0), slots(pooled, 1)]);
    assert_eq!(records::read(&life.chain.state, &keys::citations(&id)).unwrap(), vec![sources(numbered)]);
    id
}

fn declaration(id: B32, pooled: B32, numbered: B32, shares: Vec<Value>) -> Value {
    let inputs = [pooled, numbered].map(|w| S(vec![N(1), b(w), N(1), N(0), N(1)]));
    S(vec![b(id), L(inputs.to_vec()), L(vec![S(vec![N(1), N(1)])]), N(0), N(0), N(2), L(shares)])
}

fn without_composition(life: &mut Story<'_>, pooled: B32, numbered: B32) {
    let id = draft(life, false, 0x37ff & !(1 << 8));
    let data = S(vec![b(id), slots(pooled, 1), N(200)]);
    request(life, 1, (rights::COMPOSE, 1), data, 0x3801);
    request(life, 1, (code::CLASS_ADD, 3), S(recipe_class(id)), 0x3801);
    assert!(!records::exists(&life.chain.state, &keys::nft_class(&id, 1)).unwrap());
    request(life, 1, (code::CLASS_ADD, 3), S(Story::extended(id)), 0);
    approve(life, 1, id, digest(life, id), 0);
    let before = current(life, id);
    assert_eq!(before.status, Work::OPEN);
    request(life, 1, (rights::DECLARE, 1), declaration(id, pooled, numbered, vec![]), 0x3801);
    assert_eq!(current(life, id), before);
    assert!(!records::exists(&life.chain.state, &keys::compose(&id)).unwrap());
    assert!(!records::exists(&life.chain.state, &keys::recipe(&id, 1)).unwrap());
}

fn declare(life: &mut Story<'_>, id: B32, pooled: B32, numbered: B32) {
    let data = |shares| declaration(id, pooled, numbered, shares);
    request(life, 2, (rights::DECLARE, 1), data(vec![]), codes::POWER_NOT_HELD);
    // A work with two creators cannot carry over a share of the input basis.
    request(life, 1, (rights::DECLARE, 1), data(vec![N(10_000)]), codes::RECIPE_RULE);
    assert!(!records::exists(&life.chain.state, &keys::recipe(&id, 1)).unwrap());
    request(life, 1, (rights::DECLARE, 1), data(vec![]), 0);
    assert_eq!(records::read(&life.chain.state, &keys::compose(&id)).unwrap()[1], N(1));
    assert_eq!(recipe(life, id)[4..6], [N(2), N(0)]);
}

fn recipe(life: &Story<'_>, id: B32) -> Vec<Value> {
    records::read(&life.chain.state, &keys::recipe(&id, 1)).unwrap()
}

fn holding(life: &Story<'_>, id: B32) -> Holding {
    typed::get(&life.chain.state, &keys::holding(&id, 1, &addr(3))).unwrap()
}

fn class(life: &Story<'_>, id: B32) -> NftClass {
    typed::get(&life.chain.state, &keys::nft_class(&id, 1)).unwrap()
}

fn limit(life: &Story<'_>, id: B32) -> rec::ClassLife {
    rec::load(&life.chain.state, &rec::class_life(&id, 1)).unwrap().unwrap()
}

fn use_recipe(life: &mut Story<'_>, id: B32, serial: u64, rc: u16) {
    let body = S(vec![b(id), N(1), L(vec![N(serial.into())])]);
    request(life, 3, (rights::RUN, 1), body, rc);
}

fn held(life: &mut Story<'_>, id: B32, pooled: B32, numbered: B32) {
    let until = life.chain.sched.slot_start_ms(life.next() + 3).unwrap();
    let lock = S(vec![b(numbered), N(1), N(2), N(1), N(2), b(addr(4)), N(until.into()), N(0), z()]);
    let tx = request(life, 3, (rights::LOCK, 1), lock, 0);
    let hold = object_id(&tx, 0, keys::family::UNIT_HOLD);
    let locked = life.unit(numbered, 1, 2);
    assert_eq!(locked.lock_ref, hold);
    // The first burn cannot survive a failed check on the second ingredient.
    let before = holding(life, pooled);
    let entry = recipe(life, id);
    use_recipe(life, id, 2, codes::UNIT_STATE);
    assert_eq!(holding(life, pooled), before);
    assert_eq!(class(life, pooled).burned, 0);
    assert_eq!(life.unit(numbered, 1, 2), locked);
    assert_eq!(recipe(life, id), entry);
    assert_eq!(class(life, id).minted, 0);
    assert!(!records::exists(&life.chain.state, &keys::unit(&id, 1, 1)).unwrap());
    let release = || S(vec![b(hold)]);
    request(life, 3, (rights::UNLOCK, 1), release(), codes::HOLD_FIXED);
    assert_eq!(life.time(), until);
    request(life, 3, (rights::UNLOCK, 1), release(), 0);
    assert_eq!(life.unit(numbered, 1, 2).lock_ref, ZERO32);
    assert!(!records::exists(&life.chain.state, &keys::unit_hold(&hold)).unwrap());
}

fn issue(life: &mut Story<'_>, id: B32, pooled: B32, numbered: B32, n: u64) {
    let time = life.time();
    let serial = 3 - n;
    let mut entry = recipe(life, id);
    entry[5] = N(n.into());
    use_recipe(life, id, serial, 0);
    assert_eq!(recipe(life, id), entry);
    assert_eq!(life.unit(numbered, 1, serial).status, Unit::BURNED);
    for source in [pooled, numbered] {
        assert_eq!((class(life, source).burned, holding(life, source).quantity), (n, 3 - n));
    }
    assert_eq!((class(life, id).minted, holding(life, id).quantity), (n, n));
    let unit = life.unit(id, 1, n);
    assert_eq!((unit.holder, unit.status, unit.acquired_ms), (addr(3), Unit::HELD, time));
    let term: rec::UnitTerm = rec::load(&life.chain.state, &rec::unit_term(&id, 1, n)).unwrap().unwrap();
    assert_eq!(term.since_ms, time);
    let row = limit(life, id);
    assert_eq!((row.period_index, row.period_minted, row.live_open), (n - 1, 1, n));
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    life.block(cut - 1, None);
    let pooled = ingredient(life, true);
    let numbered = ingredient(life, false);
    let id = compose(life, pooled, numbered);
    declare(life, id, pooled, numbered);
    held(life, id, pooled, numbered);
    issue(life, id, pooled, numbered, 1);
    let entry = recipe(life, id);
    let first = life.unit(numbered, 1, 1);
    let row = limit(life, id);
    use_recipe(life, id, 1, 0x380d);
    assert_eq!(life.next(), cut + 33);
    without_composition(life, pooled, numbered);

    // The issue period starts at class declaration, nine slots after midnight.
    let new_period = cut + 2880 + 9;
    life.before(new_period - 1);
    use_recipe(life, id, 1, 0x380d);
    assert_eq!(limit(life, id), row);
    assert_eq!(life.unit(numbered, 1, 1), first);
    assert_eq!(holding(life, pooled).quantity, 2);
    assert_eq!(recipe(life, id), entry);
    assert!(!records::exists(&life.chain.state, &rec::unit_term(&id, 1, 2)).unwrap());
    assert_eq!(life.time(), row.period_anchor_ms + DAY);
    issue(life, id, pooled, numbered, 2);
    let spent = recipe(life, id);
    use_recipe(life, id, 3, codes::RECIPE_CLOSED);
    assert_eq!(recipe(life, id), spent);
    assert_eq!(life.unit(numbered, 1, 3).holder, addr(3));
    assert_eq!(holding(life, pooled).quantity, 1);
    assert_eq!(class(life, id).minted, 2);
    for op in [rights::COMPOSE, rights::CITE, rights::DECLARE, rights::RUN] {
        assert!(life.ok.contains(&op) && life.refused.contains(&op));
    }
}
