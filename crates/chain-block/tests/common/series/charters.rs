//! The founder and each Champion sign with different synthetic wallets.
//! The first creation crosses the calendar boundary. A second tests resignation.
use super::*;
use chain_exec::handlers::champion_lifecycle::current;
use chain_state::{records, state::StateView};
use chain_tx::{
    champion_keys::ChampionRelease,
    champion_lifecycle::{self as ch, UnsignedCharter},
    champions::ChampionCreate,
    codes,
};

pub(crate) const CASE: Case = Case {
    name: "CHARTERS",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[0, 5, 10, 13, 16, 22, 25],
    durable: &[3, 8, 14, 17, 21, 24, 27],
    blocks: 257,
    requests: run,
};

const COIN: u128 = 1_000_000_000_000_000_000;
const CAP: u128 = 200 * COIN;
const CHAMPION: u8 = 2;
const DESTINATION: u8 = 5;

fn request(life: &mut Story<'_>, who: u8, op: (u16, u16), value: Value, expected: u16) -> B32 {
    let sender = person(who);
    let order = transaction(&life.chain, life.next(), who, sender, op, value, expected);
    life.submit_signed(order, sender, (0, 0))
}

fn plan(index: u8, dissolve_at: u64) -> UnsignedCharter {
    let terms = ch::Charter {
        document: [21; 32],
        constitution: ZERO32,
        kind: 4,
        mutable: true,
        post_limit: 10,
        per_act: COIN,
        per_day: COIN * 10,
        recipient: person(if index == CHAMPION { 4 } else { 3 }),
        dissolve_at,
        destination: person(DESTINATION),
        elector: person(3),
    };
    let opening = ch::TextOpening {
        founder_edits: true,
        donation_sale: [61; 32],
        dissolution_rule: [62; 32],
        sealed_opening: [63; 32],
        fixed_terms: [64; 32],
        original_text: [65; 32],
    };
    opening.prepare(actions::NET, person(1), person(index), CAP, terms).unwrap()
}

fn record(life: &Story<'_>, id: B32) -> typed::Champion {
    typed::get(&life.chain.state, &keys::champion(&id)).unwrap()
}

fn create(life: &mut Story<'_>, index: u8, plan: &UnsignedCharter, daily_out_cap: u128, expected: u16) {
    let champion = person(index);
    let op = Op::ChampionCreate(ChampionCreate {
        champion,
        charter_hash: plan.creation_hash(),
        daily_out_cap,
        consent: wallet(index).sign(&plan.consent_digest()).to_vec(),
    });
    request(life, 1, (op.code(), op.version()), op.to_value(), expected);
    let scan: typed::ChampionScan = typed::get(&life.chain.state, &keys::champion_scan()).unwrap();
    if expected == codes::CONSENT {
        assert_eq!(scan.count, 1);
        assert!(!records::exists(&life.chain.state, &keys::champion(&champion)).unwrap());
        return;
    }
    assert_eq!(
        record(life, champion),
        typed::Champion {
            founder: person(1),
            charter_hash: plan.creation_hash(),
            daily_out_cap: CAP,
            ..Default::default()
        }
    );
    let owner = |i| typed::get::<typed::Principal, _>(&life.chain.state, &keys::principal(&person(i))).unwrap();
    assert!(owner(1).is_founder() && owner(index).is_champion());
    assert_eq!(scan.count, if index == CHAMPION { 1 } else { 2 });
    let last: typed::ChampionAt = typed::get(&life.chain.state, &keys::champion_at(scan.count - 1)).unwrap();
    assert_eq!(last.champion, champion);
}

fn release(life: &mut Story<'_>, who: u8, id: B32, expected: u16) {
    let op = Op::ChampionRelease(ChampionRelease { champion: id });
    request(life, who, (op.code(), op.version()), op.to_value(), expected);
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    let deadline = life.chain.sched.slot_start_ms(cut + 17).unwrap();
    let first = plan(CHAMPION, deadline);
    create(life, CHAMPION, &first, CAP, 0);
    assert_eq!(life.next(), cut);
    let origin = [&0xe159u16.to_be_bytes()[..], &person(CHAMPION)].concat();
    let signed = [&[0xe1, 0x59, 0, 1][..], &person(1), &first.creation_hash(), &CAP.to_be_bytes()].concat();
    assert_eq!(life.chain.state.get(&origin).unwrap().as_ref(), Some(&signed));
    create(life, CHAMPION, &first, CAP, codes::ALREADY_EXISTS);
    reveal(life, &first);
    amend_text(life, &first, deadline);
    amend_limit(life, &first);
    publish(life);
    dissolve(life, &first, deadline);
    assert_eq!(life.next(), cut + 20);
    resign(life);
    assert_eq!(life.chain.state.get(&origin).unwrap(), Some(signed));
    retained(life, &first);
    for code in [0x1101, ch::CHARTER, ch::CONSTITUTION, ch::RESIGN, ch::DISSOLVE, 0x1137] {
        assert!(life.ok.contains(&code) && life.refused.contains(&code), "missing pair {code:04X}");
    }
}

fn change(plan: &UnsignedCharter, version: u128, limit: u128, target: u8) -> Value {
    let S(mut terms) = plan.reveal() else { unreachable!() };
    terms[1] = N(version);
    terms[6] = N(limit);
    terms[11] = b(person(target));
    S(terms)
}

fn reveal(life: &mut Story<'_>, plan: &UnsignedCharter) {
    let id = person(CHAMPION);
    request(life, 3, (ch::CHARTER, 1), plan.reveal(), codes::NOT_FOUNDER);
    request(life, 1, (ch::CHARTER, 1), change(plan, 0, 10, 3), 0x3104);
    assert_eq!(current(&life.chain.state, &id).unwrap().version, 0);
    request(life, 1, (ch::CHARTER, 1), plan.reveal(), 0);
    let disclosed = current(&life.chain.state, &id).unwrap();
    assert_eq!((disclosed.version, disclosed.charter), (1, plan.creation_hash()));
    assert_eq!(disclosed.rules.destination, person(DESTINATION));
}

fn amend_text(life: &mut Story<'_>, plan: &UnsignedCharter, deadline: u64) {
    let id = person(CHAMPION);
    let before = record(life, id);
    let text_key = [&0xe15au16.to_be_bytes()[..], &id].concat();
    let latest = |x: &Story<'_>| x.chain.state.get(&text_key).unwrap();
    let history = |version: u32| [text_key.as_slice(), &version.to_be_bytes()].concat();
    let expected = |version: u32, digest: B32| {
        let text = ch::constitution_text_digest(&[
            &id,
            &[1],
            &[61; 32],
            &[62; 32],
            &person(DESTINATION),
            &deadline.to_be_bytes(),
            &[63; 32],
            &[64; 32],
            &digest,
        ]);
        [&[0xe1, 0x5a, 0, 1][..], &version.to_be_bytes(), &plan.creation_hash(), &digest, &text].concat()
    };
    let kind = (ch::CONSTITUTION, ch::TEXT_AMEND_VERSION);
    let edit = |rev, previous, next| plan.text_edit(1, rev, [previous; 32], [next; 32]).unwrap();
    request(life, 3, kind, edit(0, 65, 66), 0x3107);
    assert!(latest(life).is_none());
    request(life, 1, kind, edit(0, 65, 66), 0);
    let original = Some(expected(1, [66; 32]));
    assert_eq!(latest(life), original);
    request(life, 1, kind, edit(0, 65, 66), 0x3107);
    assert_eq!(latest(life), original);
    let S(mut changed) = edit(1, 66, 67) else { unreachable!() };
    // The sale terms are outside the founder's authority to change text.
    changed[4] = b([99; 32]);
    request(life, 1, kind, S(changed), 0x3107);
    assert_eq!(latest(life), original);
    request(life, 1, kind, edit(1, 66, 67), 0);
    assert_eq!(latest(life), Some(expected(2, [67; 32])));
    assert_eq!(life.chain.state.get(&history(1)).unwrap(), original);
    assert_eq!(life.chain.state.get(&history(2)).unwrap(), latest(life));
    assert_eq!(before, record(life, id));
}

fn amend_limit(life: &mut Story<'_>, plan: &UnsignedCharter) {
    let id = person(CHAMPION);
    let first = current(&life.chain.state, &id).unwrap();
    request(life, 1, (ch::CHARTER, 1), change(plan, 1, 11, 3), 0x3105);
    assert_eq!(current(&life.chain.state, &id).unwrap(), first);
    request(life, 1, (ch::CHARTER, 1), change(plan, 1, 11, DESTINATION), 0);
    request(life, 1, (ch::CHARTER, 1), change(plan, 1, 12, DESTINATION), codes::STALE_VERSION);
    let now = current(&life.chain.state, &id).unwrap();
    let mut allowed = first.rules;
    allowed.post_limit = 11;
    assert_eq!(now.rules, allowed);
    assert_eq!((now.version, now.charter), (2, allowed.commitment()));
    assert_ne!(now.charter, first.charter);
    assert_eq!(record(life, id).charter_hash, now.charter);
}

fn publish(life: &mut Story<'_>) {
    let id = person(CHAMPION);
    let key = keys::champion_release(&id);
    release(life, 3, id, codes::NOT_FOUNDER);
    assert!(!records::exists(&life.chain.state, &key).unwrap());
    let slot = life.next();
    let time_ms = life.time();
    release(life, 1, id, 0);
    release(life, 1, id, codes::CHAMPION_RELEASED);
    assert_eq!(
        typed::get::<typed::ChampionRelease, _>(&life.chain.state, &key).unwrap(),
        typed::ChampionRelease { slot, time_ms }
    );
    assert!(!records::exists(&life.chain.state, &keys::champion_term_key(&id, 0)).unwrap());
}

fn dissolve(life: &mut Story<'_>, plan: &UnsignedCharter, deadline: u64) {
    let id = person(CHAMPION);
    let amended = current(&life.chain.state, &id).unwrap();
    let destination = person(DESTINATION);
    let balance =
        |x: &Story<'_>, owner| money::balance(&x.chain.state, HolderKind::Principal, &owner, &x.cur()).unwrap();
    let balances = |x: &Story<'_>| (balance(x, id), balance(x, destination));
    let before = balances(life);
    assert_eq!(before, (BAL, BAL));
    let close = |x: &mut Story<'_>, version, code| request(x, 3, (ch::DISSOLVE, 1), S(vec![b(id), N(version)]), code);
    let notice = [&0xe15cu16.to_be_bytes()[..], &id].concat();
    close(life, 1, codes::STALE_VERSION);
    assert!(life.time() < deadline);
    close(life, 2, 0x3105);
    assert!(life.chain.state.get(&notice).unwrap().is_none());
    assert_eq!(current(&life.chain.state, &id).unwrap(), amended);
    assert_eq!(life.time(), deadline);
    // A third party reports the deadline. The notice records the obligation without transferring funds.
    let tx = close(life, 2, 0);
    let expected = [
        &[0xe1, 0x5c, 0, 1][..],
        &2u32.to_be_bytes(),
        &plan.creation_hash(),
        &destination,
        &deadline.to_be_bytes(),
        &deadline.to_be_bytes(),
        &life.chain.height.to_be_bytes(),
        &tx,
    ]
    .concat();
    assert_eq!(life.chain.state.get(&notice).unwrap().as_ref(), Some(&expected));
    close(life, 2, codes::TARGET_INACTIVE);
    release(life, 1, id, codes::TARGET_INACTIVE);
    assert_eq!(life.chain.state.get(&notice).unwrap(), Some(expected));
    let closed = current(&life.chain.state, &id).unwrap();
    assert!(closed.dissolved);
    assert_eq!((closed.version, closed.rules), (3, amended.rules));
    assert_eq!(record(life, id).paused, 1);
    assert_eq!(balances(life), before);
}

// Dissolution appends a notice and a revision. It must preserve both earlier versions.
fn retained(life: &Story<'_>, plan: &UnsignedCharter) {
    let id = person(CHAMPION);
    let mut terms = current(&life.chain.state, &id).unwrap().rules;
    for (version, limit, dissolved) in [(1u32, 10, false), (2, 11, false), (3, 11, true)] {
        terms.post_limit = limit;
        if version == 1 {
            assert_eq!(terms.commitment(), plan.creation_hash());
        }
        let key = [&0xe152u16.to_be_bytes()[..], &id, &version.to_be_bytes()].concat();
        let expected =
            [&[0xe1, 0x52, 0, 1][..], &version.to_be_bytes(), &[0, u8::from(dissolved)], &terms.bytes()].concat();
        assert_eq!(life.chain.state.get(&key).unwrap(), Some(expected));
    }
}

fn resign(life: &mut Story<'_>) {
    let id = person(4);
    let next = plan(4, life.time() + DAY);
    create(life, 4, &next, CAP + 1, codes::CONSENT);
    create(life, 4, &next, CAP, 0);
    let before = record(life, id);
    let leave = |x: &mut Story<'_>, who, version, code| {
        request(x, who, (ch::RESIGN, 1), S(vec![b(id), N(version)]), code);
    };
    let key = keys::founder_resignation(&id);
    leave(life, 3, 0, codes::NOT_FOUNDER);
    leave(life, 1, 1, codes::STALE_VERSION);
    assert!(!records::exists(&life.chain.state, &key).unwrap());
    leave(life, 1, 0, 0);
    assert_eq!(records::read(&life.chain.state, &key).unwrap(), [b(person(1))]);
    leave(life, 1, 0, codes::NOT_FOUNDER);
    release(life, 1, id, codes::NOT_FOUNDER);
    request(life, 1, (ch::CHARTER, 1), next.reveal(), codes::NOT_FOUNDER);
    assert_eq!(record(life, id), before);
    assert_eq!(current(&life.chain.state, &id).unwrap().version, 0);
    assert!(!records::exists(&life.chain.state, &keys::champion_release(&id)).unwrap());
}
