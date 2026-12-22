//! The identity read's `createdMs`: its created block's time, from the
//! feed's log (`Feed::block_time`), the same time `/v1/blocks/{n}` gives
//! where the hub holds that block; null where the log holds no record at
//! that height (a gap, before its first height, past its last) or a time
//! of 0; a pinned read dates from the same log.

use super::*;

/// Identity `p`'s Principal with `createdHeight` `height`.
fn created_at(s: &mut State, p: &B32, height: u64) {
    let mut pr: Principal = typed::get(s, &keys::principal(p)).unwrap();
    pr.created_height = height;
    typed::put(s, &keys::principal(p), &pr).unwrap();
}

/// The finalized block at `height` writing p's Principal, at its slot's
/// start as the taps date it.
fn writes_principal(s: &State, p: &B32, height: u64) -> FeedMsg {
    let pr: Principal = typed::get(s, &keys::principal(p)).unwrap();
    FeedMsg::Block(FeedBlock {
        height,
        slot: height,
        root: [height as u8; 32],
        time_ms: schedule().slot_start_ms(height).unwrap(),
        entries: vec![put_entry(keys::principal(p), &pr)],
        mixed: false,
        writers: Vec::new(),
    })
}

/// The log holds `heights`, each an empty block but those in `writing`,
/// which write p's Principal.
fn feed(hub: &Hub, s: &State, p: &B32, heights: std::ops::RangeInclusive<u64>, writing: &[u64]) {
    for n in heights {
        if writing.contains(&n) {
            hub.feed.apply(writes_principal(s, p, n));
        } else {
            hub.feed.apply(block(n, vec![]));
        }
    }
}

fn created_ms(hub: &Hub, path: &str) -> J {
    ok(hub, path)["data"]["createdMs"].clone()
}

#[test]
fn an_identitys_created_ms_is_its_created_blocks_time() {
    let mut s = state();
    let p = pid(1);
    created_at(&mut s, &p, 3);
    let hub = Hub::open(&dir("created-ms-held")).unwrap();
    hub.set_views(views_of(&s, None));
    feed(&hub, &s, &p, 2..=10, &[3]);
    let t = schedule().slot_start_ms(3).unwrap();
    let id = ok(&hub, &format!("/v1/identities/{}", h32(&p)))["data"].clone();
    assert_eq!((id["createdHeight"].clone(), id["createdMs"].clone()), (json!(3), json!(t)));
    assert_eq!(created_ms(&hub, &format!("/v1/identities/by-wallet/{}", h(&wallet(2)))), json!(t));
    // The blocks route, where the hub holds the block: the same time.
    hub.add_block(3, 3, [3; 32]);
    assert_eq!(ok(&hub, "/v1/blocks/3")["data"]["time"], json!(t), "both pages date it the same way");
}

#[test]
fn created_ms_is_null_in_the_feeds_gap() {
    let mut s = state();
    let p = pid(1);
    created_at(&mut s, &p, 5);
    let hub = Hub::open(&dir("created-ms-gap")).unwrap();
    hub.set_views(views_of(&s, None));
    // 2 to 4 held, 5 a gap, 6 to 10 held: block 6 writes a record, so the
    // log's next BLOCK record after 5 is 6's.
    feed(&hub, &s, &p, 2..=4, &[]);
    hub.feed.apply(FeedMsg::Gap { height: 5 });
    feed(&hub, &s, &p, 6..=10, &[6]);
    assert_eq!(hub.feed.ranges(), vec![(2, 4), (6, 10)]);
    assert_eq!(created_ms(&hub, &format!("/v1/identities/{}", h32(&p))), J::Null, "no record at 5, not 6's");
}

#[test]
fn created_ms_is_null_past_the_feed() {
    let mut s = state();
    let (early, late) = (pid(1), pid(2));
    created_at(&mut s, &early, 3);
    identity(&mut s, &late, &[wallet(3)], "");
    created_at(&mut s, &late, 12);
    let hub = Hub::open(&dir("created-ms-past")).unwrap();
    hub.set_views(views_of(&s, None));
    // The log holds 6 to 10, the finalized height.
    feed(&hub, &s, &late, 6..=10, &[6]);
    assert_eq!(hub.feed.ranges(), vec![(6, 10)]);
    for at in ["", "?at=head"] {
        assert_eq!(created_ms(&hub, &format!("/v1/identities/{}{at}", h32(&early))), J::Null, "before its first");
        assert_eq!(created_ms(&hub, &format!("/v1/identities/{}{at}", h32(&late))), J::Null, "past its last");
    }
}

#[test]
fn a_block_time_survives_a_reopen() {
    let mut s = state();
    let p = pid(1);
    created_at(&mut s, &p, 3);
    let d = dir("created-ms-reopen");
    let hub = Hub::open(&d).unwrap();
    feed(&hub, &s, &p, 2..=4, &[3]);
    let t = schedule().slot_start_ms(3).unwrap();
    assert_eq!(hub.feed.block_time(3), Some(t));
    assert_eq!(hub.feed.block_time(2), None, "a block that wrote nothing in the families has no record");
    drop(hub);
    let again = Hub::open(&d).unwrap();
    assert_eq!(again.feed.block_time(3), Some(t), "from the index the open scans");
    again.set_views(views_of(&s, None));
    assert_eq!(created_ms(&again, &format!("/v1/identities/{}", h32(&p))), json!(t));
    assert_eq!(super::super::feed::Feed::off().block_time(3), None, "a node's own hub keeps no log");
}

/// A BLOCK record with no slot time (0) dates nothing: null, as
/// `/v1/blocks/{n}` answers 404 for it; the next record, with a time,
/// reads.
#[test]
fn a_block_time_of_0_is_null() {
    let mut s = state();
    let (p, q) = (pid(1), pid(2));
    created_at(&mut s, &p, 3);
    created_at(&mut s, &q, 4);
    let hub = Hub::open(&dir("created-ms-zero")).unwrap();
    hub.set_views(views_of(&s, None));
    let FeedMsg::Block(mut untimed) = writes_principal(&s, &p, 3) else { unreachable!("a block") };
    untimed.time_ms = 0;
    hub.feed.apply(FeedMsg::Block(untimed));
    feed(&hub, &s, &q, 4..=10, &[4]);
    assert_eq!(hub.feed.ranges(), vec![(3, 10)]);
    assert_eq!(hub.feed.block_time(3), None, "a record at 3, with no time");
    assert_eq!(created_ms(&hub, &format!("/v1/identities/{}", h32(&p))), J::Null);
    let t = schedule().slot_start_ms(4).unwrap();
    assert_eq!(created_ms(&hub, &format!("/v1/identities/{}", h32(&q))), json!(t));
}

/// A read pinned to a height (`?height=`) dates the identity from the same
/// log as a read now; an identity created after the pinned height isn't
/// there.
#[test]
fn a_pinned_read_dates_the_identity_from_the_same_log() {
    let mut then = state();
    let p = pid(1);
    created_at(&mut then, &p, 3);
    let hub = Hub::open(&dir("created-ms-pinned")).unwrap();
    hub.set_views(views_of(&then, None));
    // A later pass: an identity created at 15, and finality at 20.
    let mut s = then.fork();
    let late = pid(4);
    identity(&mut s, &late, &[wallet(5)], "");
    created_at(&mut s, &late, 15);
    let mut v = views_of(&s, None);
    v.finalized.at.height = 20;
    v.head.at.height = 22;
    hub.set_views(v);
    feed(&hub, &then, &p, 2..=14, &[3]);
    feed(&hub, &s, &late, 15..=20, &[15]);
    let read = |who: &B32, q: &str| {
        let j = ok(&hub, &format!("/v1/identities/{}{q}", h32(who)));
        (j["read"]["height"].clone(), j["data"]["createdMs"].clone())
    };
    let (t3, t15) = (schedule().slot_start_ms(3).unwrap(), schedule().slot_start_ms(15).unwrap());
    assert_eq!(read(&p, "?height=10"), (json!(10), json!(t3)));
    assert_eq!(read(&p, ""), (json!(20), json!(t3)));
    assert_eq!(read(&late, ""), (json!(20), json!(t15)));
    assert_eq!(get(&hub, &format!("/v1/identities/{}?height=10", h32(&late))).status, 404, "not there at 10");
}
