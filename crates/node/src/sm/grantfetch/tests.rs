use super::*;
use proptest::prelude::*;

const T: u64 = 1_794_012_000;
const DAY: u64 = 86_400;

fn h(n: u8) -> String {
    format!("0x{:064x}", n)
}

fn key(n: u8) -> String {
    format!("0x{:064x}", 0x1000 + n as u32)
}

fn peers(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("peer{i}")).collect()
}

fn vote(hash: u8, k: u8, cycle: u32, from: &str) -> Event {
    Event::Want {
        hash: h(hash),
        why: Why::Vote { key_id: key(k), cycle },
        from: Some(from.into()),
        key_known: true,
        until: Some(T + DAY),
    }
}

fn join(hash: u8) -> Event {
    Event::Want { hash: h(hash), why: Why::Join, from: None, key_known: true, until: None }
}

fn tick(s: State, now: u64, peers: &[String]) -> (State, Vec<Effect>) {
    step(&Cfg::default(), s, Event::Tick { weights: Some(20763), peers: peers.to_vec() }, now)
}

fn asked(fx: &[Effect]) -> Vec<(String, Vec<String>)> {
    fx.iter()
        .filter_map(|f| match f {
            Effect::Ask { peer, hashes } => Some((peer.clone(), hashes.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn a_vote_for_an_unknown_grant_is_held_logged_and_asked_for_in_the_same_pass() {
    let cfg = Cfg::default();
    let (s, fx) = step(&cfg, State::default(), vote(1, 1, 20764, "peer3"), T);
    assert_eq!(fx, vec![Effect::Log(Line::VoteHeld { hash: h(1), key_id: key(1), cycle: 20764 })]);
    let (s, fx) = tick(s, T, &peers(5));
    // The relayer first, then peers not asked yet.
    assert_eq!(
        asked(&fx),
        vec![("peer0".into(), vec![h(1)]), ("peer1".into(), vec![h(1)]), ("peer3".into(), vec![h(1)])]
    );
    let w = &s.wants[&h(1)];
    assert_eq!((w.tries, w.next_at), (1, T + 20));
}

#[test]
fn wanting_again_adds_reasons_and_relayers_and_logs_nothing() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer3"), T);
    let (s2, fx) = step(&cfg, s.clone(), vote(1, 1, 20764, "peer4"), T + 5);
    assert!(fx.is_empty());
    assert_eq!(s2.wants[&h(1)].relayers, BTreeSet::from(["peer3".to_string(), "peer4".to_string()]));
    assert_eq!(s2.wants[&h(1)].since, T);
    // A join's reason makes it last as long as a join's want.
    let (s3, _) = step(&cfg, s2, join(1), T + 6);
    assert_eq!(s3.wants[&h(1)].until, Some(T + 6 + cfg.join_for));
}

#[test]
fn asks_again_on_the_schedule_and_new_peers_first() {
    let (mut s, _) = step(&Cfg::default(), State::default(), vote(1, 1, 20764, "peer0"), T);
    let ps = peers(8);
    let mut rounds: Vec<(u64, BTreeSet<String>)> = Vec::new();
    let mut now = T;
    while now < T + 3600 {
        let (s2, fx) = tick(s, now, &ps);
        s = s2;
        let round: BTreeSet<String> = asked(&fx).into_iter().map(|(p, _)| p).collect();
        if !round.is_empty() {
            rounds.push((now - T, round));
        }
        now += 1;
    }
    let times: Vec<u64> = rounds.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, vec![0, 20, 120, 240, 600, 1200, 3000]);
    // The relayer each time, and every other peer once before any is asked
    // a second time.
    assert!(rounds.iter().all(|(_, r)| r.contains("peer0") && r.len() == 3));
    let first: BTreeSet<String> = rounds[..3].iter().flat_map(|(_, r)| r.iter().cloned()).collect();
    assert_eq!(first.len(), 7, "{rounds:?}");
    assert!(rounds[3].1.contains("peer7"), "{rounds:?}");
    // Nothing before it is due.
    let (s2, fx) = tick(s.clone(), s.wants[&h(1)].next_at - 1, &ps);
    assert!(asked(&fx).is_empty());
    assert_eq!(s2, s);
}

#[test]
fn a_vote_s_want_ends_when_its_asks_are_used_up() {
    let cfg = Cfg::default();
    let (mut s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    let mut asks = 0;
    let mut ended = Vec::new();
    let mut now = T;
    while now < T + DAY - 1 && !s.wants.is_empty() {
        let (s2, fx) = tick(s, now, &peers(3));
        s = s2;
        asks += asked(&fx).len().min(1);
        ended.extend(fx.into_iter().filter(|f| matches!(f, Effect::Log(Line::Ended { .. }))));
        now += 10;
    }
    assert_eq!(asks, cfg.max_tries as usize);
    assert_eq!(ended, vec![Effect::Log(Line::Ended { hashes: vec![h(1)] })]);
    assert!(now < T + 8 * 3600, "it ends after its last wait, not at the end of its day");
    // The same vote, judged again, does not want it again for that cycle.
    let (s, fx) = step(&cfg, s, vote(1, 1, 20764, "peer0"), now);
    assert!(fx.is_empty() && s.wants.is_empty());
    assert!(tracks(&s, &h(1), 20764));
}

#[test]
fn a_want_ends_at_its_time() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    let (s, _) = tick(s, T, &peers(3));
    let (s2, fx) = tick(s.clone(), T + DAY - 1, &peers(0));
    assert!(fx.is_empty());
    assert_eq!(s2, s);
    let (s, fx) = tick(s, T + DAY, &peers(3));
    assert_eq!(fx, vec![Effect::Log(Line::Ended { hashes: vec![h(1)] })]);
    assert!(s.wants.is_empty() && tracks(&s, &h(1), 20764));
}

#[test]
fn each_reason_an_answer_gives_is_logged_once() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    let (s, _) = tick(s, T, &peers(3));
    let missed = |m| Event::Answer { peer: "peer0".into(), held: vec![], missed: vec![(h(1), m)] };
    let (s, fx) = step(&cfg, s, missed(Miss::NotHeld), T + 1);
    assert_eq!(fx, vec![Effect::Log(Line::Missed { hashes: vec![h(1)], miss: Miss::NotHeld, retry_in: Some(19) })]);
    let (s, fx) = step(&cfg, s, missed(Miss::NotHeld), T + 2);
    assert!(fx.is_empty());
    let (s, fx) = step(&cfg, s, missed(Miss::BlockNotCheckable), T + 3);
    assert_eq!(fx.len(), 1);
    assert_eq!(s.wants[&h(1)].last_miss, Some(Miss::BlockNotCheckable));
    // An answer for a hash not wanted (any more) changes nothing.
    let (s2, fx) = step(
        &cfg,
        s.clone(),
        Event::Answer { peer: "x".into(), held: vec![h(9)], missed: vec![(h(8), Miss::Invalid)] },
        T + 4,
    );
    assert!(fx.is_empty());
    assert_eq!(s2, s);
}

#[test]
fn a_peer_that_answered_invalid_is_not_asked_again() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    let (s, _) = tick(s, T, &peers(2));
    let (s, _) =
        step(&cfg, s, Event::Answer { peer: "peer0".into(), held: vec![], missed: vec![(h(1), Miss::Invalid)] }, T + 1);
    for now in [T + 20, T + 80, T + 200] {
        let (_, fx) = tick(s.clone(), now, &peers(2));
        assert!(asked(&fx).iter().all(|(p, _)| p != "peer0"), "{fx:?}");
    }
}

#[test]
fn held_by_any_route_ends_the_want() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    let (s, _) = step(&cfg, s, vote(2, 2, 20764, "peer0"), T);
    let (s, fx) = step(&cfg, s, Event::Answer { peer: "peer0".into(), held: vec![h(1)], missed: vec![] }, T + 1);
    assert!(fx.is_empty());
    let (s, fx) = step(&cfg, s, Event::Held { hash: h(2) }, T + 2);
    assert!(fx.is_empty() && s.wants.is_empty());
    let (s2, _) = step(&cfg, s.clone(), Event::Held { hash: h(3) }, T + 3);
    assert_eq!(s2, s);
}

#[test]
fn at_most_two_distinct_grants_per_key_and_cycle() {
    let cfg = Cfg::default();
    let mut s = State::default();
    for n in 1..=2 {
        s = step(&cfg, s, vote(n, 1, 20764, "peer0"), T).0;
    }
    let (s, fx) = step(&cfg, s, vote(3, 1, 20764, "peer0"), T);
    assert_eq!(fx, vec![Effect::Log(Line::Refused { hash: h(3), cycle: 20764, why: Refusal::PerKey })]);
    assert!(!s.wants.contains_key(&h(3)));
    // Refused once, then passed over without a word.
    let (s, fx) = step(&cfg, s, vote(3, 1, 20764, "peer1"), T + 1);
    assert!(fx.is_empty());
    // A hash already wanted is no new hash; another cycle has its own room.
    let (s, fx) = step(&cfg, s, vote(2, 1, 20764, "peer1"), T + 1);
    assert!(fx.is_empty());
    let (s, _) = step(&cfg, s, vote(3, 1, 20765, "peer1"), T + 1);
    assert!(s.wants.contains_key(&h(3)));
}

#[test]
fn unknown_keys_are_bounded_per_relaying_peer() {
    let cfg = Cfg { unknown_per_peer: 2, ..Cfg::default() };
    let unknown = |n: u8, from: &str| Event::Want {
        hash: h(n),
        why: Why::Vote { key_id: key(n), cycle: 20764 },
        from: Some(from.into()),
        key_known: false,
        until: Some(T + DAY),
    };
    let mut s = State::default();
    for n in 1..=2 {
        s = step(&cfg, s, unknown(n, "peer0"), T).0;
    }
    let (s, fx) = step(&cfg, s, unknown(3, "peer0"), T);
    assert_eq!(fx, vec![Effect::Log(Line::Refused { hash: h(3), cycle: 20764, why: Refusal::PerPeer })]);
    let (s, _) = step(&cfg, s, unknown(4, "peer1"), T);
    assert_eq!(s.wants.len(), 3);
}

/// A full book: a new unverified want takes the place of the oldest want
/// of the peer that brought the most, if that peer brought more than the
/// new one's; verified wants and a join's are not bounded by it.
#[test]
fn a_full_book_gives_way_to_a_peer_that_brought_fewer_and_takes_verified_ones() {
    let cfg = Cfg { max_wants: 2, ..Cfg::default() };
    let unknown = |n: u8, from: &str| Event::Want {
        hash: h(n),
        why: Why::Vote { key_id: key(n), cycle: 20764 },
        from: Some(from.into()),
        key_known: false,
        until: Some(T + DAY),
    };
    let mut s = State::default();
    for n in 1..=2 {
        s = step(&cfg, s, unknown(n, "peer0"), T + n as u64).0;
    }
    // peer0 brought both: its oldest gives way to peer1's.
    let (s, fx) = step(&cfg, s, unknown(3, "peer1"), T + 3);
    assert_eq!(fx, vec![Effect::Log(Line::Refused { hash: h(1), cycle: 20764, why: Refusal::Displaced })]);
    assert_eq!(s.wants.keys().cloned().collect::<Vec<_>>(), vec![h(2), h(3)]);
    assert!(!holds(&s, &h(1), 20764), "not spent: wanted again, it may come back");
    // One each now: peer1 brought no fewer than any other.
    let (s, fx) = step(&cfg, s, unknown(4, "peer1"), T + 4);
    assert_eq!(fx, vec![Effect::Log(Line::Refused { hash: h(4), cycle: 20764, why: Refusal::Full })]);
    // peer2 brought none: peer0's last gives way (logged once a cycle).
    let (s, fx) = step(&cfg, s, unknown(5, "peer2"), T + 5);
    assert!(fx.is_empty());
    assert_eq!(s.wants.keys().cloned().collect::<Vec<_>>(), vec![h(3), h(5)]);
    // A verified vote is bounded per key, and a full book doesn't stop it.
    let (s, _) = step(&cfg, s, vote(6, 6, 20764, "peer0"), T);
    let (s, fx) = step(&cfg, s, join(7), T);
    assert!(fx.is_empty());
    assert_eq!(s.wants.len(), 4);
}

#[test]
fn a_join_s_grants_wait_for_weights_and_are_asked_until_held() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), join(1), T);
    let (s, fx) = step(&cfg, s, Event::Tick { weights: None, peers: peers(3) }, T);
    assert!(asked(&fx).is_empty(), "no weights to check its wallet by yet");
    let mut s = s;
    let mut asks = 0;
    for i in 0..1000u64 {
        let (s2, fx) = tick(s, T + i * 60, &peers(3));
        s = s2;
        asks += asked(&fx).len().min(1);
    }
    assert!(asks > cfg.max_tries as usize, "{asks}");
    assert!(s.wants.contains_key(&h(1)));
    // A week on, it is not asked for any more.
    let (s, fx) = tick(s, T + cfg.join_for, &peers(3));
    assert_eq!(fx, vec![Effect::Log(Line::Ended { hashes: vec![h(1)] })]);
    assert!(s.wants.is_empty() && persist(&s).join.is_empty());
}

#[test]
fn prune_forgets_old_cycles_and_keeps_a_join_s() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20760, "peer0"), T);
    let (s, _) = step(&cfg, s, vote(2, 1, 20764, "peer0"), T);
    let (s, _) = step(&cfg, s, join(3), T);
    let (s, fx) = step(&cfg, s, Event::Prune { floor: 20762 }, T);
    assert!(fx.is_empty());
    assert_eq!(s.wants.keys().cloned().collect::<Vec<_>>(), vec![h(2), h(3)]);
    assert_eq!(s.per_key.keys().copied().collect::<Vec<_>>(), vec![20764]);
}

#[test]
fn a_restart_keeps_a_join_s_wants_and_asks_them_at_once() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), join(1), T);
    let (s, _) = step(&cfg, s, vote(2, 1, 20764, "peer0"), T);
    let (s, _) = tick(s, T, &peers(3));
    let back = restore(&cfg, persist(&s));
    assert_eq!(back.wants.keys().cloned().collect::<Vec<_>>(), vec![h(1)]);
    assert_eq!((back.wants[&h(1)].tries, back.wants[&h(1)].since), (0, T));
    assert_eq!(back.wants[&h(1)].until, Some(T + cfg.join_for), "a week from when it began, not from the restart");
    let (_, fx) = tick(back, T + 5, &peers(3));
    assert_eq!(asked(&fx).len(), 3);
}

#[test]
fn the_view_names_each_want() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    let (s, _) = step(&cfg, s, join(2), T);
    let (s, _) = step(
        &cfg,
        s,
        Event::Want {
            hash: h(3),
            why: Why::Roster { cycle: 20764 },
            from: Some("peer1".into()),
            key_known: true,
            until: Some(T + DAY),
        },
        T,
    );
    let (s, _) = tick(s, T, &peers(1));
    let (s, _) = step(
        &cfg,
        s,
        Event::Answer { peer: "peer0".into(), held: vec![], missed: vec![(h(1), Miss::WalletCap)] },
        T + 1,
    );
    let v = view(&s);
    let why: Vec<(&str, Option<&str>)> = v.iter().map(|w| (w.why.as_str(), w.last_miss.as_deref())).collect();
    assert_eq!(why, vec![("VOTE", Some("WALLET_CAP")), ("JOIN", None), ("ROSTER", None)]);
}

#[test]
fn the_encoding_is_the_vectors_one() {
    let e = vote(1, 1, 20764, "peer0");
    let j = serde_json::to_value(&e).unwrap();
    assert_eq!(j["Want"]["why"]["Vote"]["cycle"], 20764);
    assert_eq!(serde_json::to_value(Why::Join).unwrap(), serde_json::json!("Join"));
    let back: Event = serde_json::from_value(j).unwrap();
    assert_eq!(back, e);
}

#[test]
fn relayers_take_all_but_one_place_and_go_back_in_line_when_they_lack_it() {
    let cfg = Cfg::default();
    let mut s = State::default();
    for p in ["peer0", "peer1", "peer2"] {
        s = step(&cfg, s, vote(1, 1, 20764, p), T).0;
    }
    let (s, fx) = tick(s, T, &peers(5));
    let to: Vec<String> = asked(&fx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(to, vec!["peer0", "peer1", "peer3"], "two relayers and one other peer");
    let (s, _) =
        step(&cfg, s, Event::Answer { peer: "peer0".into(), held: vec![], missed: vec![(h(1), Miss::NotHeld)] }, T + 1);
    assert!(!s.wants[&h(1)].relayers.contains("peer0"));
}

#[test]
fn a_new_cycle_s_vote_starts_the_asks_again() {
    let cfg = Cfg::default();
    let (mut s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    for i in 0..5 {
        s = tick(s, T + i * 700, &peers(3)).0;
    }
    assert_eq!(s.wants[&h(1)].tries, 5);
    // The wallet's daily cap held it; the next day's vote names it again.
    let (s, _) = step(&cfg, s, vote(1, 1, 20765, "peer1"), T + DAY / 2);
    let w = &s.wants[&h(1)];
    assert_eq!((w.tries, w.next_at), (0, T + DAY / 2));
}

#[test]
fn an_unverified_want_names_one_relayer_extends_nothing_and_asks_three_times() {
    let cfg = Cfg::default();
    let unknown = |from: &str, until: u64| Event::Want {
        hash: h(1),
        why: Why::Vote { key_id: key(1), cycle: 20764 },
        from: Some(from.into()),
        key_known: false,
        until: Some(until),
    };
    let (s, fx) = step(&cfg, State::default(), unknown("peer0", T + DAY), T);
    assert!(fx.is_empty(), "no line per unverified vote: {fx:?}");
    // Its relayer is asked first (it passed on no vote it couldn't judge).
    assert_eq!(s.wants[&h(1)].relayers, BTreeSet::from(["peer0".to_string()]));
    assert!(!s.wants[&h(1)].verified);
    let (s2, _) = step(&cfg, s.clone(), unknown("peer1", T + DAY), T);
    assert_eq!(s2, s, "a second unverified vote changes nothing");
    let mut s = s;
    let mut asks = Vec::new();
    for i in 0..1000u64 {
        let now = T + i * 10;
        let (s2, fx) = tick(s, now, &peers(3));
        s = s2;
        if !asked(&fx).is_empty() {
            asks.push(now - T);
        }
    }
    // Three asks, within an hour.
    assert_eq!(asks, vec![0, 300, 3000]);
}

#[test]
fn one_answer_writes_one_line_per_reason() {
    let cfg = Cfg::default();
    let mut s = State::default();
    for n in 1..=3 {
        s = step(&cfg, s, vote(n, n, 20764, "peer0"), T).0;
    }
    let (s, _) = tick(s, T, &peers(3));
    let missed = (1..=3).map(|n| (h(n), Miss::NotHeld)).collect();
    let (_, fx) = step(&cfg, s, Event::Answer { peer: "peer1".into(), held: vec![], missed }, T + 2);
    assert_eq!(
        fx,
        vec![Effect::Log(Line::Missed { hashes: vec![h(1), h(2), h(3)], miss: Miss::NotHeld, retry_in: Some(18) })]
    );
}

/// 7 Nov: a grant signed by a wallet linked to its account since this
/// node's latest weights is left (its wallet holds no TDH there). The ask
/// is given back, the want waits for new weights, and they make it due at
/// once.
#[test]
fn new_weights_make_a_grant_left_for_want_of_them_due_at_once() {
    let cfg = Cfg::default();
    let unknown = Event::Want {
        hash: h(1),
        why: Why::Vote { key_id: key(1), cycle: 20764 },
        from: Some("peer0".into()),
        key_known: false,
        until: Some(T + DAY),
    };
    let (s, _) = step(&cfg, State::default(), unknown, T);
    let (s, _) = tick(s, T, &peers(3));
    assert_eq!(s.wants[&h(1)].tries, 1);
    let no_weights = |p: &str| Event::Answer { peer: p.into(), held: vec![], missed: vec![(h(1), Miss::NoWeights)] };
    let (s, fx) = step(&cfg, s, no_weights("peer0"), T + 1);
    assert_eq!(fx, vec![Effect::Log(Line::Missed { hashes: vec![h(1)], miss: Miss::NoWeights, retry_in: None })]);
    // The second peer's answer to the same ask gives nothing back again.
    let (s, _) = step(&cfg, s, no_weights("peer1"), T + 2);
    assert_eq!((s.wants[&h(1)].tries, s.wants[&h(1)].next_at), (0, WAIT_WEIGHTS));
    // Its three asks are not spent while it waits.
    let (s, fx) = tick(s, T + 12 * 3600, &peers(3));
    assert!(fx.is_empty(), "{fx:?}");
    let (s, fx) = step(&cfg, s, Event::Tick { weights: Some(20764), peers: peers(3) }, T + 12 * 3600 + 1);
    assert_eq!(asked(&fx).len(), 3, "asked again with the new weights");
    assert_eq!((s.weights_day, s.wants[&h(1)].tries), (Some(20764), 1));
}

/// A grant whose reference block this node doesn't see on its chain: the
/// peer that sent it is asked again (every copy names the same block).
#[test]
fn a_block_off_this_node_s_chain_is_not_the_peer_s_fault() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    let (s, _) = tick(s, T, &peers(3));
    let (s, _) = step(
        &cfg,
        s,
        Event::Answer { peer: "peer1".into(), held: vec![], missed: vec![(h(1), Miss::NotCanonical)] },
        T + 1,
    );
    assert!(s.wants[&h(1)].refused_by.is_empty());
    let (_, fx) = tick(s, T + 20, &peers(3));
    assert!(asked(&fx).iter().any(|(p, _)| p == "peer1"));
}

/// A verified want of one cycle is not tracked for the next: a vote of the
/// next cycle starts its asks again.
#[test]
fn tracks_is_per_cycle() {
    let cfg = Cfg::default();
    let (s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    assert!(tracks(&s, &h(1), 20764) && !tracks(&s, &h(1), 20765));
    let (s, _) = step(&cfg, s, vote(1, 1, 20765, "peer0"), T);
    assert!(tracks(&s, &h(1), 20765));
}

#[test]
fn wants_made_at_different_times_fall_due_together() {
    let cfg = Cfg::default();
    let (mut s, _) = step(&cfg, State::default(), vote(1, 1, 20764, "peer0"), T);
    s = tick(s, T, &peers(3)).0;
    s = step(&cfg, s, vote(2, 2, 20764, "peer0"), T + 3).0;
    let mut together = None;
    for now in T + 3..T + 400 {
        let (s2, fx) = tick(s, now, &peers(3));
        s = s2;
        let both = asked(&fx).iter().any(|(_, hs)| hs.len() == 2);
        if both && together.is_none() {
            together = Some(now - T);
        }
    }
    assert_eq!(together, Some(120), "one request per peer from the third ask on");
    assert_eq!(s.wants[&h(1)].next_at, s.wants[&h(2)].next_at);
}

/// A forged vote's want (a key no held grant proves) ends without
/// keeping the hash from a real vote later in the cycle.
#[test]
fn an_unverified_want_s_end_does_not_stop_a_real_vote_s_ask() {
    let cfg = Cfg::default();
    let forged = Event::Want {
        hash: h(1),
        why: Why::Vote { key_id: key(9), cycle: 20764 },
        from: Some("peer0".into()),
        key_known: false,
        until: Some(T + DAY),
    };
    let (mut s, _) = step(&cfg, State::default(), forged, T);
    assert!(holds(&s, &h(1), 20764) && !holds(&s, &h(2), 20764));
    let mut now = T;
    while s.wants.contains_key(&h(1)) && now < T + 3 * 3600 {
        s = tick(s, now, &peers(3)).0;
        now += 10;
    }
    assert!(!s.wants.contains_key(&h(1)), "its three asks are used up");
    assert!(holds(&s, &h(1), 20764), "the shell skips another unverified vote naming it");
    assert!(!holds(&s, &h(1), 20765));
    assert!(!tracks(&s, &h(1), 20764));
    assert!(admits(&cfg, &s, &h(1), &key(1), 20764));
    let (s, fx) = step(&cfg, s, vote(1, 1, 20764, "peer1"), now);
    assert_eq!(fx, vec![Effect::Log(Line::VoteHeld { hash: h(1), key_id: key(1), cycle: 20764 })]);
    assert!(s.wants[&h(1)].verified);
}

/// The shell checks a held vote's signature only when the machine would
/// want its grant.
#[test]
fn admits_says_whether_a_verified_vote_would_be_wanted() {
    let cfg = Cfg { max_wants: 3, ..Cfg::default() };
    let mut s = State::default();
    for n in 1..=2 {
        s = step(&cfg, s, vote(n, 1, 20764, "peer0"), T).0;
    }
    assert!(admits(&cfg, &s, &h(1), &key(1), 20764), "wanted already");
    assert!(!admits(&cfg, &s, &h(3), &key(1), 20764), "its key has its two");
    assert!(admits(&cfg, &s, &h(3), &key(2), 20764));
    s = step(&cfg, s, vote(3, 2, 20764, "peer0"), T).0;
    assert!(admits(&cfg, &s, &h(4), &key(3), 20764), "a full book doesn't stop a verified vote");
    assert!(tracks(&s, &h(1), 20764) && !tracks(&s, &h(4), 20764));
}

/// A verified vote for a hash its key counts already, whose want ended
/// when its grant came: wanted again, taking no new place (the key keeps
/// its two).
#[test]
fn a_hash_its_key_counts_already_is_wanted_again_without_a_new_place() {
    let cfg = Cfg::default();
    let mut s = State::default();
    for n in 1..=2 {
        s = step(&cfg, s, vote(n, 1, 20764, "peer0"), T).0;
    }
    s = step(&cfg, s, Event::Held { hash: h(1) }, T).0;
    assert!(admits(&cfg, &s, &h(1), &key(1), 20764));
    let (s, fx) = step(&cfg, s, vote(1, 1, 20764, "peer1"), T + 1);
    assert!(s.wants.contains_key(&h(1)), "{fx:?}");
    assert_eq!(s.per_key[&20764][&key(1)].len(), 2);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Log(Line::Refused { .. }))));
}

/// A hash another key wants, named by a verified vote of a key whose two
/// places are taken: `step` ignores the vote, so `admits` says no and the
/// shell checks no signature for it.
#[test]
fn another_key_s_want_does_not_admit_a_vote_past_its_key_s_bound() {
    let cfg = Cfg::default();
    let mut s = State::default();
    for n in 1..=2 {
        s = step(&cfg, s, vote(n, 1, 20764, "peer0"), T).0;
    }
    s = step(&cfg, s, vote(5, 2, 20764, "peer0"), T).0;
    assert!(!admits(&cfg, &s, &h(5), &key(1), 20764), "key 1 is full; key 2's want doesn't open it");
    let (s2, fx) = step(&cfg, s.clone(), vote(5, 1, 20764, "peer1"), T + 1);
    assert!(fx.is_empty() && s2 == s, "step ignores it");
}

/// A hash wanted only by an unverified vote, named by a verified vote
/// whose key has its two hashes already: not admitted, so the shell does
/// not check that vote's signature on every pass.
#[test]
fn an_unverified_want_does_not_admit_a_verified_vote_past_its_key_s_bound() {
    let cfg = Cfg::default();
    let mut s = State::default();
    for n in 1..=2 {
        s = step(&cfg, s, vote(n, 1, 20764, "peer0"), T).0;
    }
    let forged = Event::Want {
        hash: h(7),
        why: Why::Vote { key_id: key(9), cycle: 20764 },
        from: Some("peer1".into()),
        key_known: false,
        until: Some(T + DAY),
    };
    s = step(&cfg, s, forged, T).0;
    assert!(!admits(&cfg, &s, &h(7), &key(1), 20764), "key 1 is full");
    assert!(admits(&cfg, &s, &h(7), &key(2), 20764), "key 2 has room");
    let (s2, _) = step(&cfg, s.clone(), vote(7, 1, 20764, "peer2"), T + 1);
    assert!(!s2.wants[&h(7)].verified, "the want stays as it was");
    // A dropped hash is not reopened through a live want of another cycle.
    let mut d = State::default();
    d.dropped.entry(20764).or_default().insert(h(8));
    let other = Event::Want {
        hash: h(8),
        why: Why::Roster { cycle: 20765 },
        from: Some("p".into()),
        key_known: true,
        until: Some(T + DAY),
    };
    d = step(&cfg, d, other, T).0;
    let (d2, _) = step(&cfg, d.clone(), vote(8, 3, 20764, "peer0"), T);
    assert_eq!(d2.wants[&h(8)].why, d.wants[&h(8)].why, "no reason added for the dropped cycle");
}

/// A new key's held vote (unverified) ends after its three asks, and the
/// same or another unverified vote doesn't start it again that cycle, so
/// one held vote can't use up its relayer's room; a verified vote still
/// can.
#[test]
fn an_unverified_want_ends_for_the_cycle() {
    let cfg = Cfg::default();
    let unknown = |from: &str| Event::Want {
        hash: h(1),
        why: Why::Vote { key_id: key(9), cycle: 20764 },
        from: Some(from.into()),
        key_known: false,
        until: Some(T + DAY),
    };
    let (mut s, _) = step(&cfg, State::default(), unknown("peer0"), T);
    let mut now = T;
    while s.wants.contains_key(&h(1)) {
        s = tick(s, now, &peers(3)).0;
        now += 10;
    }
    let (s2, fx) = step(&cfg, s.clone(), unknown("peer1"), now);
    assert!(fx.is_empty() && !s2.wants.contains_key(&h(1)), "not again this cycle");
    assert_eq!(s2.per_peer, s.per_peer, "no room used");
    let (s3, _) = step(&cfg, s, vote(1, 1, 20764, "peer1"), now);
    assert!(s3.wants[&h(1)].verified, "a verified vote still asks");
}

// ------------------------------------------------------------ properties

fn event() -> impl Strategy<Value = Event> {
    let hash = 0u8..12;
    let k = 0u8..4;
    let cycle = 20760u32..20766;
    let peer = (0u8..5).prop_map(|p| format!("peer{p}"));
    let miss = prop_oneof![
        Just(Miss::NotHeld),
        Just(Miss::BlockNotCheckable),
        Just(Miss::NoWeights),
        Just(Miss::WalletCap),
        Just(Miss::Invalid),
        Just(Miss::NoAnswer),
        Just(Miss::NotCanonical)
    ];
    prop_oneof![
        (hash.clone(), k, cycle.clone(), peer.clone(), any::<bool>()).prop_map(|(n, k, c, p, known)| Event::Want {
            hash: h(n),
            why: Why::Vote { key_id: key(k), cycle: c },
            from: Some(p),
            key_known: known,
            until: Some(T + DAY),
        }),
        (hash.clone(), cycle.clone(), peer.clone()).prop_map(|(n, c, p)| Event::Want {
            hash: h(n),
            why: Why::Roster { cycle: c },
            from: Some(p),
            key_known: true,
            until: Some(T + 3600)
        }),
        hash.clone().prop_map(join),
        (
            peer.clone(),
            proptest::collection::vec(hash.clone(), 0..3),
            proptest::collection::vec((hash.clone(), miss), 0..3)
        )
            .prop_map(|(p, held, missed)| Event::Answer {
                peer: p,
                held: held.into_iter().map(h).collect(),
                missed: missed.into_iter().map(|(n, m)| (h(n), m)).collect()
            }),
        hash.prop_map(|n| Event::Held { hash: h(n) }),
        (proptest::option::of(20760u32..20766), 0usize..5)
            .prop_map(|(w, n)| Event::Tick { weights: w, peers: peers(n) }),
        cycle.prop_map(|c| Event::Prune { floor: c }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, ..ProptestConfig::default() })]

    /// The bounds on asking hold after any sequence, no move is illegal, asks go
    /// only to connected peers, only for wanted hashes that are due and
    /// have asks left, a full book gives way only to a peer that brought
    /// fewer, and a restart at any point keeps every join's want.
    #[test]
    fn bounds_hold_and_a_restart_keeps_a_join_s_wants(events in proptest::collection::vec((event(), 0u64..400), 1..80)) {
        let cfg = Cfg { max_wants: 6, unknown_per_peer: 3, join_for: 6 * 3600, ..Cfg::default() };
        let mut s = State::default();
        let mut now = T;
        let mut ended: BTreeSet<String> = BTreeSet::new();
        for (e, dt) in events {
            now += dt;
            let connected: Vec<String> = match &e { Event::Tick { peers, .. } => peers.clone(), _ => vec![] };
            let before = s.clone();
            let brought: Vec<String> = match &e {
                Event::Held { hash } => vec![hash.clone()],
                Event::Answer { held, .. } => held.clone(),
                _ => vec![],
            };
            let e_seen = e.clone();
            let new_weights = matches!(&e_seen, Event::Tick { weights, .. } if *weights != before.weights_day);
            let (s2, fx) = step(&cfg, s, e, now);
            let mut peers_of: BTreeMap<String, usize> = BTreeMap::new();
            for f in &fx {
                let illegal = matches!(f, Effect::Illegal { .. });
                prop_assert!(!illegal);
                if let Effect::Ask { peer, hashes } = f {
                    prop_assert!(connected.contains(peer));
                    for x in hashes {
                        prop_assert!(s2.wants.contains_key(x));
                        *peers_of.entry(x.clone()).or_default() += 1;
                        let w = &before.wants[x];
                        // Never a peer whose copy of it was invalid.
                        prop_assert!(!w.refused_by.contains(peer), "{} asked of {} again", x, peer);
                        // Due (or waiting for the new weights), within its
                        // time, with asks left: one more ask.
                        prop_assert!(w.next_at <= now || (new_weights && w.next_at == WAIT_WEIGHTS), "{} early", x);
                        prop_assert!(w.until.is_none_or(|u| now < u), "{} past its time", x);
                        prop_assert!(tries_left(&cfg, w) != Some(0), "{} with no asks left", x);
                        prop_assert_eq!(s2.wants[x].tries, w.tries + 1);
                    }
                }
            }
            for n in peers_of.values() {
                prop_assert!(*n <= cfg.peers_per_ask as usize);
            }
            // A refusal of a kind is logged once a cycle.
            for f in &fx {
                if let Effect::Log(Line::Refused { cycle, why, .. }) = f {
                    prop_assert!(!before.refusals.get(cycle).is_some_and(|r| r.contains(why)));
                }
            }
            if let Event::Want { hash, why, from, .. } = &e_seen {
                // A want leaves on a want only to make room, and then only
                // an unverified one whose peer held more than the new one's.
                let gone: Vec<&String> = before.wants.keys().filter(|x| !s2.wants.contains_key(*x)).collect();
                prop_assert!(gone.len() <= 1);
                if let Some(x) = gone.first() {
                    let held = |p: &str| {
                        before.wants.values().filter(|w| !w.verified && w.owner.as_deref().unwrap_or_default() == p).count()
                    };
                    let v = &before.wants[*x];
                    prop_assert!(!v.verified && s2.wants.contains_key(hash));
                    let mine = held(from.as_deref().unwrap_or_default());
                    prop_assert!(held(v.owner.as_deref().unwrap_or_default()) > mine);
                }
                // An unverified reason for a hash spent that cycle adds nothing.
                if let Some(c) = cycle_of(why) {
                    let unverified = matches!(why, Why::Roster { .. })
                        || matches!(e_seen, Event::Want { key_known: false, .. });
                    if unverified && before.spent.get(&c).is_some_and(|d| d.contains(hash)) && !before.wants.contains_key(hash) {
                        prop_assert!(!s2.wants.contains_key(hash));
                    }
                }
            }
            for m in s2.per_key.values() {
                for hs in m.values() {
                    prop_assert!(hs.len() <= cfg.hashes_per_key as usize);
                }
            }
            for m in s2.per_peer.values() {
                for n in m.values() {
                    prop_assert!(*n <= cfg.unknown_per_peer);
                }
            }
            let unverified = s2.wants.values().filter(|w| !w.verified).count();
            prop_assert!(unverified <= cfg.max_wants as usize);
            for w in s2.wants.values() {
                let limit = if w.verified { cfg.max_tries } else { cfg.max_tries_unverified };
                prop_assert!(has_join(w) || w.tries <= limit);
                prop_assert!(w.relayers.len() <= 4);
                prop_assert!(w.verified || w.relayers.len() <= 1);
            }
            for f in &fx {
                if let Effect::Log(Line::Ended { hashes }) = f {
                    ended.extend(hashes.iter().cloned());
                }
            }
            // A hash dropped for a cycle is not wanted again for it.
            if let Event::Want { hash, why: Why::Vote { cycle, .. } | Why::Roster { cycle }, .. } = &e_seen {
                if before.dropped.get(cycle).is_some_and(|d| d.contains(hash)) {
                    prop_assert_eq!(s2.wants.get(hash), before.wants.get(hash));
                }
            }
            // Only an ended want's hash is dropped; refusals keep nothing.
            for d in s2.dropped.values() {
                prop_assert!(d.is_subset(&ended));
            }
            // A join's want leaves only when the grant is here or past its
            // time.
            for (x, w) in &before.wants {
                if has_join(w) && !s2.wants.contains_key(x) {
                    let over = w.until.is_some_and(|u| now >= u);
                    prop_assert!(brought.contains(x) || over, "{} left unheld", x);
                }
            }
            // `admits` says whether a verified vote would be taken: yes, and
            // its key's hashes hold the hash after it; no, and it changes
            // nothing.
            for (n, k, c) in [(1u8, 1u8, 20761u32), (3, 2, 20762), (5, 0, 20763), (7, 3, 20764), (9, 1, 20765)] {
                let e = Event::Want {
                    hash: h(n),
                    why: Why::Vote { key_id: key(k), cycle: c },
                    from: Some("peer9".into()),
                    key_known: true,
                    until: Some(T + DAY),
                };
                let yes = admits(&cfg, &s2, &h(n), &key(k), c);
                let (s3, fx) = step(&cfg, s2.clone(), e, now);
                if yes {
                    prop_assert!(s3.per_key.get(&c).and_then(|m| m.get(&key(k))).is_some_and(|r| r.contains(&h(n))));
                    prop_assert!(s3.wants.contains_key(&h(n)), "admits said yes, step didn't take it");
                } else {
                    // A refusal may be logged; nothing is wanted or counted.
                    let only_refusals = fx.iter().all(|f| matches!(f, Effect::Log(Line::Refused { .. })));
                    prop_assert!(only_refusals);
                    let same = s3.wants == s2.wants && s3.per_key == s2.per_key && s3.per_peer == s2.per_peer;
                    prop_assert!(same, "admits said no, step took it");
                }
            }
            // A restart keeps exactly the join's wants, each due at once,
            // with its start and end.
            let back = restore(&cfg, persist(&s2));
            let joins: Vec<&String> = s2.wants.iter().filter(|(_, w)| has_join(w)).map(|(x, _)| x).collect();
            prop_assert_eq!(back.wants.keys().collect::<Vec<_>>(), joins);
            for (x, w) in &back.wants {
                prop_assert!(w.verified && w.tries == 0 && w.next_at <= now);
                prop_assert_eq!(w.since, s2.wants[x].since);
                prop_assert_eq!(w.until, Some(w.since + cfg.join_for));
            }
            s = s2;
        }
    }
}
