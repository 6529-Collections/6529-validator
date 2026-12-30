use super::*;
use ::keys::{bls, digests};
use chain_tx::{champion_governance::finding, champion_keys as ck, champion_lifecycle as life};

// The list is a message. The chain checks who can post it and how often.
// Check its endorsements separately, without installing any term key.
fn endorsed(x: &mut Run) -> ([u8; 2], ck::ChampionList) {
    let members = [3u8, 4].map(|i| bls::SecretKey::from_ikm(&[i; 32]).unwrap());
    let [a, b] = members.each_ref().map(|sk| sk.public_key());
    let accounts = governance::pair_roster(x, [(3, a.to_bytes()), (4, b.to_bytes())]);
    let mut list = ck::ChampionList {
        champion: person(2),
        term: 0,
        seat_table: [32; 32],
        attempt: 0,
        step: 1,
        turn: 0,
        digest: [33; 32],
        mark: 0,
        sender_day: (x.now / DAY) as u32,
        sender_index: 0,
        seats: vec![3],
        out: vec![0],
        endorsers: vec![3],
        signature: vec![],
    };
    let message = digests::ChampionList {
        champion: list.champion,
        term: list.term,
        seat_table: list.seat_table,
        attempt: list.attempt,
        step: list.step,
        turn: list.turn,
        digest: list.digest,
        mark: list.mark,
        seats: &list.seats,
        out: &list.out,
    };
    let [s, t] = members.each_ref().map(|sk| sk.sign_champion_list(&actions::NET, &message));
    let signature = bls::aggregate(&[&s, &t]).unwrap();
    list.signature = signature.to_bytes().to_vec();
    assert!(bls::fast_aggregate_verify(&[&a, &b], &ck::list_digest(&actions::NET, &list), &signature));
    (accounts, list)
}

#[test]
fn the_founder_releases_once_and_each_active_sender_has_one_post_per_window() {
    let mut x = Run::new();
    founder::create(&mut x);
    let id = person(2);
    let ([first, second], mut list) = endorsed(&mut x);
    let op = |l: &ck::ChampionList| Op::ChampionList(Box::new(l.clone()));
    address(&mut x, first, &op(&list), codes::NOT_RELEASED);
    let release = Op::ChampionRelease(ck::ChampionRelease { champion: id });
    signed(&mut x, 5, &release, codes::NOT_FOUNDER);
    signed(&mut x, 1, &release, 0);
    let slot = x.p.epochs.slot_at(x.now).unwrap();
    let window = ck::list_window(slot);
    let day = list.sender_day;
    let last = |x: &Run| typed::get::<typed::ChampionListLast, _>(&x.s, &keys::champion_list_last(&id)).unwrap();
    address(&mut x, second, &op(&list), codes::LIST_SENDER);
    assert!(!records::exists(&x.s, &keys::champion_list_last(&id)).unwrap());
    address(&mut x, first, &op(&list), 0);
    address(&mut x, first, &op(&list), codes::LIST_SENT);
    assert_eq!(last(&x), typed::ChampionListLast { window, day, sent: vec![1] });
    list.sender_index = 1;
    signed(&mut x, second, &op(&list), 0);
    assert_eq!(last(&x).sent, vec![3]);
    x.now += ck::LIST_WINDOW_SLOTS * u64::from(x.p.rules.slot_ms);
    signed(&mut x, 1, &release, codes::CHAMPION_RELEASED);
    address(&mut x, second, &op(&list), 0);
    assert_eq!(last(&x), typed::ChampionListLast { window: window + 1, day, sent: vec![2] });
    assert_eq!(
        typed::get::<typed::ChampionRelease, _>(&x.s, &keys::champion_release(&id)).unwrap(),
        typed::ChampionRelease { slot, time_ms: T }
    );
    assert!(!records::exists(&x.s, &keys::champion_term_key(&id, 0)).unwrap());
}

#[test]
fn a_reviewer_can_join_only_with_an_enrolled_runner_and_active_key() {
    let mut x = Run::new();
    founder::create(&mut x);
    let key = provider::market(&mut x);
    let (id, who) = (person(2), person(SELLER));
    x.now = T + 2 * HOUR;
    x.request(SELLER, who, (life::RUNNER, 1), S(vec![b(id), N(0), Value::Bool(true)]), 0);
    let volunteer = |x: &mut Run, action: u8, index: Option<u16>, want| {
        let bytes = index.map(|n| n.to_be_bytes().to_vec()).unwrap_or_default();
        x.request(
            SELLER,
            who,
            (finding::CODE, 1),
            S(vec![b(id), N(action.into()), N(0), z(), z(), N(0), N(0), N(0), N(0), Value::Bytes(bytes)]),
            want,
        )
    };
    let pool = |kind: u8, suffix: &[u8]| [&[0xe1, 0x6e][..], &id, &[kind], suffix].concat();
    let entry = |payload: &[u8]| Some([&[0xe1, 0x6e, 0, 1][..], payload].concat());
    let check = |x: &Run, generation: u64, len: u32| {
        assert_eq!(
            x.s.get(&pool(0, &[])).unwrap(),
            entry(&[&generation.to_be_bytes()[..], &len.to_be_bytes()].concat())
        )
    };
    let seat = pool(1, &0u32.to_be_bytes());
    let reverse = pool(2, &who);
    volunteer(&mut x, finding::JOIN, Some(0), 0x311c);
    x.now = (x.now / DAY + 1) * DAY;
    volunteer(&mut x, finding::JOIN, Some(1), 0x311c);
    assert!(x.s.get(&pool(0, &[])).unwrap().is_none());
    volunteer(&mut x, finding::JOIN, Some(0), 0);
    volunteer(&mut x, finding::JOIN, Some(0), codes::ALREADY_EXISTS);
    check(&x, 1, 1);
    assert_eq!(x.s.get(&reverse).unwrap(), entry(&0u32.to_be_bytes()));
    assert_eq!(
        x.s.get(&seat).unwrap(),
        entry(&[&who[..], &addr(SELLER), &0u16.to_be_bytes(), &key.public_key()].concat())
    );
    volunteer(&mut x, finding::LEAVE, None, 0);
    volunteer(&mut x, finding::LEAVE, None, codes::NOT_FOUND);
    check(&x, 2, 0);
    assert!(x.s.get(&seat).unwrap().is_none());
    assert!(x.s.get(&reverse).unwrap().is_none());
}
