//! The lists machine's rules, one test each: the requesting side of
//! CHAIN-SPEC 3.5's chain-tdh-lists, with 5.2's
//! keeping. P61 has no vectors for it; each case is written from the text.

use chain_node::sm::lists::{Answer, Cfg, Effect, Event, Illegal, ListNeed, Lists};
use chain_tx::hash::B32;

type M = Lists<String>;

const T: u64 = 1_000;

fn root(n: u8) -> B32 {
    [n; 32]
}

/// Day 7's lists key in these tests.
const K: B32 = [0x77; 32];

fn up(m: &mut M, peer: &str, rack: bool, oldest: u64) {
    m.apply(T, Event::Up { peer: peer.into(), rack });
    m.apply(T, Event::Status { peer: peer.into(), oldest_body_slot: oldest });
}

/// Wallets of 600 entries (3 chunks of 256), no changes, and 40 actors (2
/// chunks of 32).
fn need() -> Event<String> {
    Event::Need {
        day: 7,
        key: K,
        slot: 500,
        lists: vec![
            ListNeed { list: 1, root: root(1), count: 600 },
            ListNeed { list: 2, root: root(2), count: 0 },
            ListNeed { list: 4, root: root(4), count: 40 },
        ],
    }
}

/// One wallet chunk.
fn one() -> Event<String> {
    Event::Need { day: 7, key: K, slot: 500, lists: vec![ListNeed { list: 1, root: root(1), count: 100 }] }
}

fn asks(fx: &[Effect<String>]) -> Vec<(String, u64, u8, u64)> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Ask { peer, id, list, chunk, .. } => Some((peer.clone(), *id, *list, *chunk)),
            _ => None,
        })
        .collect()
}

/// 3.5: a list of `count` entries has `ceil(count / size)` chunks of 256, 32
/// for actors; an empty list needs none. One request outstanding a peer.
#[test]
fn chunks_and_one_request_a_peer() {
    let mut m: M = Lists::new(Cfg::default());
    for p in ["a", "b"] {
        up(&mut m, p, true, 0);
    }
    let fx = m.apply(T, need());
    let a = asks(&fx);
    assert_eq!(a.len(), 2, "one a peer: {a:?}");
    assert_eq!(m.left(7, K), 5, "3 wallet chunks and 2 actor chunks");
    assert_eq!((a[0].2, a[0].3), (1, 0));
    assert_eq!((a[1].2, a[1].3), (1, 1));
}

/// Every chunk in: the day is complete.
#[test]
fn every_chunk_completes_the_day() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    let mut fx = m.apply(T, need());
    let mut done = false;
    for _ in 0..10 {
        let Some((peer, id, _, _)) = asks(&fx).into_iter().next() else { break };
        fx = m.apply(T, Event::Answer { peer, id, answer: Answer::Good });
        done |= fx.contains(&Effect::Complete { day: 7, key: K });
    }
    assert!(done);
    assert!(m.days().is_empty());
}

/// A day whose every list is empty is complete at once.
#[test]
fn empty_lists_need_no_fetch() {
    let mut m: M = Lists::new(Cfg::default());
    let fx =
        m.apply(T, Event::Need { day: 3, key: K, slot: 9, lists: vec![ListNeed { list: 3, root: root(3), count: 0 }] });
    assert_eq!(fx, vec![Effect::Complete { day: 3, key: K }]);
}

/// 5.2: a peer keeps a day's lists as long as its block's body, so a peer
/// whose oldest body is after the applying block's slot isn't asked; nor
/// is one with no status yet.
#[test]
fn only_peers_that_keep_the_body() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "pruned", true, 501);
    m.apply(T, Event::Up { peer: "unknown".into(), rack: true });
    assert!(asks(&m.apply(T, need())).is_empty());
    m.apply(T, Event::Up { peer: "keeps".into(), rack: false });
    let fx = m.apply(T, Event::Status { peer: "keeps".into(), oldest_body_slot: 500 });
    assert_eq!(asks(&fx).iter().map(|a| a.0.clone()).collect::<Vec<_>>(), vec!["keeps".to_string()]);
}

/// Racks first: while a rack may be asked, homes aren't; a home takes the
/// next chunk once every rack has one.
#[test]
fn racks_first_then_homes() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "home", false, 0);
    up(&mut m, "rack", true, 0);
    let fx = m.apply(T, one());
    assert_eq!(asks(&fx).iter().map(|a| a.0.clone()).collect::<Vec<_>>(), vec!["rack".to_string()]);
    let fx = m.apply(T, need());
    assert!(asks(&fx).is_empty(), "day 7 is held already");
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "home", false, 0);
    up(&mut m, "rack", true, 0);
    let fx = m.apply(T, need());
    let order: Vec<String> = asks(&fx).into_iter().map(|a| a.0).collect();
    assert_eq!(order, vec!["rack".to_string(), "home".to_string()]);
}

/// 0x00: the peer doesn't hold it, for no charge; it isn't asked for the
/// day again for `retry_ms`, and another peer is.
#[test]
fn not_held_charges_nothing() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    up(&mut m, "b", true, 0);
    let fx = m.apply(T, need());
    let first = asks(&fx)[0].clone();
    let fx = m.apply(T, Event::Answer { peer: first.0.clone(), id: first.1, answer: Answer::NotHeld });
    assert!(!fx.iter().any(|e| matches!(e, Effect::Penalize { .. })));
    assert!(asks(&fx).is_empty(), "the other peer is busy, and this one isn't asked for the day");
    let fx = m.apply(T + Cfg::default().retry_ms, Event::Tick);
    assert!(
        asks(&fx).contains(&(first.0.clone(), asks(&fx)[0].1, 1, 0)),
        "asked again after retry_ms: {:?}",
        asks(&fx)
    );
}

/// A bad chunk charges its peer once and rests it; another peer is asked
/// for the chunk.
#[test]
fn a_bad_chunk_charges_and_moves() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    up(&mut m, "b", true, 0);
    let fx = m.apply(T, one());
    let (peer, id, list, chunk) = asks(&fx)[0].clone();
    let fx = m.apply(T, Event::Answer { peer: peer.clone(), id, answer: Answer::Bad("a root that differs") });
    assert!(fx.contains(&Effect::Penalize { peer: peer.clone(), why: "a root that differs" }));
    let again: Vec<_> = asks(&fx).into_iter().filter(|a| a.2 == list && a.3 == chunk).collect();
    assert_eq!(again.len(), 1, "the chunk asked again");
    assert_ne!(again[0].0, peer, "of another peer");
}

/// Review Medium: a peer that sent a bad chunk rests for `rest_ms`: no
/// chunk is asked of it before, though chunks are left and it is free, and
/// one may be at `rest_ms`.
#[test]
fn a_bad_peer_rests_for_rest_ms() {
    let rest = Cfg::default().rest_ms;
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    up(&mut m, "b", true, 0);
    let fx = m.apply(T, need());
    let bad = asks(&fx).into_iter().find(|x| x.0 == "a").expect("a asked");
    m.apply(T, Event::Answer { peer: "a".into(), id: bad.1, answer: Answer::Bad("a root that differs") });
    let mut before = Vec::new();
    for t in (T + 1_000..T + rest).step_by(10_000) {
        before.extend(asks(&m.apply(t, Event::Tick)));
    }
    before.extend(asks(&m.apply(T + rest - 1, Event::Tick)));
    assert!(before.iter().all(|x| x.0 != "a"), "asked while resting: {before:?}");
    assert!(m.left(7, K) > 0, "chunks are left");
    let at = asks(&m.apply(T + rest, Event::Tick));
    assert!(at.iter().any(|x| x.0 == "a"), "asked at rest_ms: {at:?}");
}

/// A transport failure, or no answer within `request_ms`, charges nothing
/// and the chunk is asked again.
#[test]
fn failures_charge_nothing() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    let fx = m.apply(T, need());
    let (peer, id, ..) = asks(&fx)[0].clone();
    let fx = m.apply(T, Event::Answer { peer: peer.clone(), id, answer: Answer::Failed });
    assert!(!fx.iter().any(|e| matches!(e, Effect::Penalize { .. })));
    assert_eq!(asks(&fx).len(), 1, "asked again");
    let (_, id2, ..) = asks(&fx)[0].clone();
    let fx = m.apply(T + Cfg::default().request_ms, Event::Tick);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Penalize { .. })));
    let (_, id3, ..) = asks(&fx)[0].clone();
    assert_ne!(id3, id2, "the timed-out request was given up and asked anew");
    // The late answer is dropped.
    let late = m.apply(T + Cfg::default().request_ms, Event::Answer { peer, id: id2, answer: Answer::Good });
    assert!(!late.iter().any(|e| matches!(e, Effect::Complete { .. } | Effect::Illegal(_))));
}

/// At most `max_days` days at once; a day past them is refused, said so
/// (`NoRoom`), and taken once there is room.
#[test]
fn days_are_bounded() {
    let mut m: M = Lists::new(Cfg::default());
    let need = |day| Event::Need { day, key: K, slot: 1, lists: vec![ListNeed { list: 1, root: root(1), count: 1 }] };
    let mut refused = Vec::new();
    for day in 0..6u32 {
        let fx = m.apply(T, need(day));
        refused.extend(fx.iter().filter(|e| matches!(e, Effect::NoRoom { .. })).cloned());
    }
    assert_eq!(m.days(), [0, 1, 2, 3].map(|d| (d, K)).to_vec());
    assert_eq!(refused, vec![Effect::NoRoom { day: 4, key: K }, Effect::NoRoom { day: 5, key: K }]);
    assert!(m.apply(T, need(2)).is_empty(), "a day being fetched, asked again, changes nothing");
    m.apply(T, Event::Forget { day: 0, key: K });
    assert!(!m.apply(T, need(4)).iter().any(|e| matches!(e, Effect::NoRoom { .. })));
    assert_eq!(m.days(), [1, 2, 3, 4].map(|d| (d, K)).to_vec());
}

/// A forgotten day is asked no more, and its late answers are dropped.
#[test]
fn forgetting_a_day() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    let fx = m.apply(T, need());
    let (peer, id, ..) = asks(&fx)[0].clone();
    m.apply(T, Event::Forget { day: 7, key: K });
    let fx = m.apply(T, Event::Answer { peer, id, answer: Answer::Good });
    assert!(asks(&fx).is_empty() && m.days().is_empty());
}

/// A gone peer's request goes to another.
#[test]
fn a_gone_peer() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    let fx = m.apply(T, one());
    assert_eq!(asks(&fx).len(), 1);
    up(&mut m, "b", true, 0);
    let fx = m.apply(T, Event::Down { peer: "a".into() });
    assert!(asks(&fx).iter().any(|(p, _, l, c)| p == "b" && (*l, *c) == (1, 0)));
}

/// Illegal moves are reported and change nothing.
#[test]
fn illegal_moves() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    let fx = m.apply(T, need());
    let (_, id, ..) = asks(&fx)[0].clone();
    let before = m.clone();
    assert_eq!(m.apply(T - 1, Event::Tick), vec![Effect::Illegal(Illegal::ClockBack { now_ms: T - 1, was_ms: T })]);
    assert_eq!(
        m.apply(T, Event::Answer { peer: "x".into(), id, answer: Answer::Good }),
        vec![Effect::Illegal(Illegal::WrongPeer { id })]
    );
    let twice = vec![ListNeed { list: 1, root: root(1), count: 1 }, ListNeed { list: 1, root: root(1), count: 1 }];
    assert_eq!(
        m.apply(T, Event::Need { day: 8, key: K, slot: 1, lists: twice }),
        vec![Effect::Illegal(Illegal::BadList { day: 8, list: 1 })]
    );
    let five = vec![ListNeed { list: 5, root: root(1), count: 1 }];
    assert_eq!(
        m.apply(T, Event::Need { day: 8, key: K, slot: 1, lists: five }),
        vec![Effect::Illegal(Illegal::BadList { day: 8, list: 5 })]
    );
    assert_eq!(m, before);
}

/// Shell M3: a fetch is a day and its lists key. Two items for one day, on
/// two forks, are two fetches; both are asked, and each completes alone.
#[test]
fn two_items_for_one_day_are_two_fetches() {
    let mut m: M = Lists::new(Cfg::default());
    up(&mut m, "a", true, 0);
    up(&mut m, "b", true, 0);
    let other: B32 = [0x78; 32];
    let one =
        |key, r| Event::Need { day: 7, key, slot: 500, lists: vec![ListNeed { list: 1, root: root(r), count: 10 }] };
    let fx = m.apply(T, one(K, 1));
    let first = asks(&fx);
    let fx = m.apply(T, one(other, 2));
    let second = asks(&fx);
    assert_eq!(m.days(), vec![(7, K), (7, other)]);
    assert_eq!((first.len(), second.len()), (1, 1), "{first:?} {second:?}");
    let fx = m.apply(T, Event::Answer { peer: second[0].0.clone(), id: second[0].1, answer: Answer::Good });
    assert!(fx.contains(&Effect::Complete { day: 7, key: other }));
    assert_eq!(m.days(), vec![(7, K)], "the other fetch goes on");
}

/// Shell M3: when every peer that may serve a fetch has said 0x00, that is
/// a round; after `unavailable_rounds` rounds the fetch ends, said so,
/// charging no one. A peer whose oldest body is after the block, or that
/// rests, isn't waited for.
#[test]
fn a_fetch_no_peer_holds_ends_after_three_rounds() {
    let cfg = Cfg::default();
    let mut m: M = Lists::new(cfg);
    up(&mut m, "a", true, 0);
    up(&mut m, "b", false, 0);
    up(&mut m, "pruned", true, 900);
    let mut now = T;
    let mut fx = m.apply(now, one());
    let mut ended = Vec::new();
    for round in 1..=cfg.unavailable_rounds {
        // Each asked peer says 0x00; the round ends when both have.
        let mut rounds_fx = Vec::new();
        for (peer, id, ..) in asks(&fx) {
            rounds_fx.extend(m.apply(now, Event::Answer { peer, id, answer: Answer::NotHeld }));
        }
        let more = asks(&rounds_fx);
        for (peer, id, ..) in more {
            rounds_fx.extend(m.apply(now, Event::Answer { peer, id, answer: Answer::NotHeld }));
        }
        ended.extend(rounds_fx.iter().filter(|e| matches!(e, Effect::Unavailable { .. })).cloned());
        assert!(!rounds_fx.iter().any(|e| matches!(e, Effect::Penalize { .. })));
        if round < cfg.unavailable_rounds {
            assert!(ended.is_empty(), "round {round}");
            now += cfg.retry_ms;
            fx = m.apply(now, Event::Tick);
        }
    }
    assert_eq!(ended, vec![Effect::Unavailable { day: 7, key: K }]);
    assert!(m.days().is_empty());
}

/// A fetch whose peers never answer (no 0x00, only timeouts) ends too,
/// once no chunk has come for `stall_ms`, so it holds no place for good.
#[test]
fn a_fetch_no_chunk_comes_for_ends_after_stall_ms() {
    let cfg = Cfg::default();
    let mut m: M = Lists::new(cfg);
    up(&mut m, "a", true, 0);
    m.apply(T, one());
    let fx = m.apply(T + cfg.stall_ms - 1, Event::Tick);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Unavailable { .. })));
    let fx = m.apply(T + cfg.stall_ms, Event::Tick);
    assert!(fx.contains(&Effect::Unavailable { day: 7, key: K }), "{fx:?}");
    assert!(m.days().is_empty());
}
