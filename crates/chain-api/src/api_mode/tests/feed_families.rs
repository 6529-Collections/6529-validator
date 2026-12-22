//! The feed's families added later (`feed::LATER_FAMILIES`): ValidatorAuth
//! and KeyAuthAt in the feed and the rest of the registration tree out; a
//! ValidatorAuth rewrite that moves only lastVoteMs left out; the height a
//! log carries each from, kept beside the log across restarts and moved to
//! the log's end when the log moved past what this release wrote;
//! `/v1/status`'s `familiesFrom`; and a filtered read from below that
//! height 410.
//!
//! Every wallet, key and figure here is made up.

use chain_exec::typed::{KeyAuthAt, ValidatorAuth};

use super::super::feed::{in_feed, in_feed_key, only_vote_time, Feed, LATER_FAMILIES};
use super::super::taps::{carried_writes, feed_entries};
use super::*;

/// Block `h`'s KeyAuthAt write: wallet 1's account's key at index `h`.
fn key_at(h: u64) -> (Vec<u8>, Option<Vec<u8>>) {
    put_entry(keys::key_auth_at(&address_word(&wallet(1)), h as u8), &KeyAuthAt { key_id: [h as u8; 32] })
}

/// Block `h`'s binding write: wallet `h` bound to identity 3.
fn bind(h: u64) -> (Vec<u8>, Option<Vec<u8>>) {
    let b = typed::AddressBinding { principal_id: pid(3), via: 8, cid: ZERO32, bound_cycle: 0, index: 1 };
    put_entry(keys::address_binding(&wallet(h as u8)), &b)
}

/// A feed folder whose log holds blocks 1 to `old`, each with a binding
/// write and no KeyAuthAt, and no file beside it: as a release before the
/// family left it.
fn old_log(name: &str, old: u64) -> PathBuf {
    let d = dir(name);
    let hub = Hub::open(&d).unwrap();
    for h in 1..=old {
        hub.feed.apply(block(h, vec![bind(h)]));
    }
    drop(hub);
    std::fs::remove_file(d.join("families-from")).unwrap();
    d
}

/// The heights of a feed answer's blocks.
fn heights(f: &J) -> Vec<J> {
    f["data"]["blocks"].as_array().unwrap().iter().map(|b| b["height"].clone()).collect()
}

/// Account `n`: wallet `n`'s address account.
fn account(n: u8) -> B32 {
    address_word(&wallet(n))
}

/// A registration of wallet 1, with `weight` and `last_vote_ms`.
fn auth(weight: u64, last_vote_ms: u64) -> ValidatorAuth {
    ValidatorAuth {
        auth_version: 1,
        auth_day: 20_790,
        wallet: wallet(1),
        keys: 1,
        listed: 1,
        weight,
        weight_day: 20_799,
        authorized_ms: T0,
        last_vote_ms,
        ..ValidatorAuth::default()
    }
}

/// Account `n`'s ValidatorAuth write of `a`.
fn auth_at(n: u8, a: &ValidatorAuth) -> (Vec<u8>, Option<Vec<u8>>) {
    put_entry(keys::validator_auth(&account(n)), a)
}

/// ValidatorAuth and KeyAuthAt join the feed, as later families; the rest
/// of the registration tree stays out.
#[test]
fn the_feed_carries_validator_auth_and_key_auth_at_and_no_other_registration_record() {
    let a = account(1);
    assert!(in_feed(keys::family::KEY_AUTH_AT) && in_feed_key(&keys::key_auth_at(&a, 0)));
    assert!(in_feed(keys::family::VALIDATOR_AUTH) && in_feed_key(&keys::validator_auth(&a)));
    assert_eq!(LATER_FAMILIES, [keys::family::VALIDATOR_AUTH, keys::family::KEY_AUTH_AT]);
    for f in [0x0C10, 0x0C11, 0x0C13, 0x0C15, 0x0C16, 0x0C17, 0x0C18, 0x0C19, 0x0C1A, 0x0C21, 0x0C24] {
        assert!(!in_feed(f), "0x{f:04x}");
    }
    assert!(!in_feed_key(&keys::key_auth(&[7; 32])));
}

/// A ValidatorAuth write that moves only lastVoteMs, or nothing, is a
/// counted vote's rewrite; one that changes another field, with lastVoteMs
/// or without, or that makes or removes the record, is a change, as is a
/// value that doesn't decode.
#[test]
fn a_validator_auth_write_is_a_vote_time_rewrite_only_when_nothing_else_moved() {
    let bytes = |a: &ValidatorAuth| auth_at(1, a).1.unwrap();
    let was = bytes(&auth(400, T0));
    let only = |now: &[u8]| only_vote_time(Some(was.as_slice()), Some(now));
    assert!(only(&bytes(&auth(400, T0 + 384_000))), "a counted vote");
    assert!(only(&was), "the same value");
    assert!(!only(&bytes(&auth(500, T0))), "a new weight");
    assert!(!only(&bytes(&auth(500, T0 + 384_000))), "a new weight with a vote");
    assert!(!only(&bytes(&ValidatorAuth { listed: 0, ..auth(400, T0 + 384_000) })), "unlisted with a vote");
    assert!(!only(&[1, 2, 3]), "a value that doesn't decode");
    assert!(!only_vote_time(None, Some(was.as_slice())), "a registration appears");
    assert!(!only_vote_time(Some(was.as_slice()), None), "a registration goes");
    assert!(!only_vote_time(None, None));
}

/// Of a block's writes over its parent's state, the feed takes all but a
/// counted vote's rewrite of account 1's ValidatorAuth: account 2's new
/// weight, account 3's new registration, account 4's removal and a
/// KeyAuthAt. The vote's rewrite stays out of the log and of `/v1/feed`;
/// a later block that changes account 1's weight carries its value whole,
/// the newer lastVoteMs with it.
#[test]
fn a_last_vote_ms_only_rewrite_stays_out_of_the_feed() {
    let mut parent = state();
    for n in [1, 2, 4] {
        typed::put(&mut parent, &keys::validator_auth(&account(n)), &auth(400, T0)).unwrap();
    }
    let vote = auth_at(1, &auth(400, T0 + 384_000));
    let gone = (keys::validator_auth(&account(4)), None);
    let others = vec![auth_at(2, &auth(500, T0)), auth_at(3, &auth(100, T0)), gone];
    let mut diff: chain_state::Diff = others.iter().cloned().collect();
    diff.extend([vote, key_at(6)]);
    let six = feed_entries(&parent.prepare(diff).unwrap());
    let mut want = others;
    want.push(key_at(6));
    want.sort();
    assert_eq!(six, want, "every write but the vote's, in key order");
    let weight = auth_at(1, &auth(450, T0 + 768_000));
    let seven = feed_entries(&parent.prepare([weight.clone()].into_iter().collect()).unwrap());
    assert_eq!(seven, vec![weight.clone()]);
    let hub = Hub::open(&dir("feed-vote-time")).unwrap();
    hub.feed.apply(block(6, six));
    // Block 7 with its writers kept: no transaction wrote the record.
    let b7 = FeedBlock {
        height: 7,
        slot: 7,
        root: [7; 32],
        time_ms: T0 + 7,
        writers: vec![None; seven.len()],
        entries: seven,
        mixed: false,
    };
    hub.feed.apply(FeedMsg::Block(b7));
    let mut v = views_of(&state(), None);
    v.finalized.at.height = 7;
    hub.set_views(v);
    let f = ok(&hub, "/v1/feed?from=6&families=0x0c12");
    assert_eq!(heights(&f), vec![json!(6), json!(7)]);
    let keys_of = |b: &J| b["records"].as_array().unwrap().iter().map(|r| r["key"].clone()).collect::<Vec<_>>();
    let mine = json!(h(&keys::validator_auth(&account(1))));
    assert!(!keys_of(&f["data"]["blocks"][0]).contains(&mine), "the vote's rewrite isn't in block 6");
    assert_eq!(keys_of(&f["data"]["blocks"][0]).len(), 3, "accounts 2, 3 and 4");
    assert_eq!(keys_of(&f["data"]["blocks"][1]), vec![mine]);
    assert_eq!(f["data"]["blocks"][1]["records"][0]["value"], json!(h(&weight.1.unwrap())));
    let writer = json!({ "kind": "system", "step": "REGISTRATION" });
    assert_eq!(f["data"]["blocks"][1]["records"][0]["writer"], writer, "the registration tree's own work, not SYSTEM");
}

/// A ValidatorAuth write whose parent record can't be read (a witness's
/// key it doesn't prove) is carried, a vote's rewrite too; read, the same
/// rewrite is left out.
#[test]
fn a_validator_auth_write_over_a_parent_record_that_cant_be_read_is_carried() {
    let vote = auth_at(1, &auth(400, T0 + 384_000));
    let diff: chain_state::Diff = [vote.clone()].into_iter().collect();
    let was = auth_at(1, &auth(400, T0)).1;
    assert_eq!(carried_writes(&diff, |_| Err::<Option<Vec<u8>>, ()>(())), vec![vote]);
    assert!(carried_writes(&diff, |_| Ok::<_, ()>(was.clone())).is_empty());
}

/// A family the file names that this release doesn't carry (a later
/// release wrote it, then the node went back to this one) is dropped from
/// the heights and from the file: this release's blocks lack it, so a later
/// release must not trust the height it had.
#[test]
fn a_family_this_release_doesnt_carry_is_dropped_from_the_file() {
    let d = old_log("families-down", 10);
    std::fs::write(d.join("families-from"), "end 10\n0x0c13 3\n0x0c14 6\n").unwrap();
    let hub = Hub::open(&d).unwrap();
    let from = hub.feed.families_from();
    assert_eq!(from.keys().copied().collect::<Vec<_>>(), LATER_FAMILIES.to_vec());
    assert_eq!((from[&keys::family::VALIDATOR_AUTH], from[&keys::family::KEY_AUTH_AT]), (11, 6));
    let file = std::fs::read_to_string(d.join("families-from")).unwrap();
    assert!(!file.contains("0x0c13"), "{file}");
    assert_eq!(get(&hub, "/v1/status").json()["data"]["familiesFrom"], json!({ "0x0c12": 11, "0x0c14": 6 }));
}

/// A fresh log carries a later family from its first height; a log an
/// older release wrote, from the height after its end. A restart keeps
/// that height while the log ends where this release left it; once the
/// log has moved past the end the file names (an older release wrote on
/// after this one), the family is carried from the log's new end on. An
/// off feed (a node's own hub) names none.
#[test]
fn a_log_carries_a_later_family_from_the_end_it_had_when_a_release_first_carried_it() {
    let k = keys::family::KEY_AUTH_AT;
    let fresh = Hub::open(&dir("families-fresh")).unwrap();
    assert_eq!(fresh.feed.families_from().get(&k), Some(&1));
    let d = old_log("families-old", 5);
    let hub = Hub::open(&d).unwrap();
    assert_eq!(hub.feed.families_from().get(&k), Some(&6));
    for h in 6..=8 {
        hub.feed.apply(block(h, vec![key_at(h)]));
    }
    drop(hub);
    let hub = Hub::open(&d).unwrap();
    assert_eq!(hub.feed.families_from().get(&k), Some(&6), "kept while the log ends where this release left it");
    for h in 9..=10 {
        hub.feed.apply(block(h, vec![key_at(h)]));
    }
    drop(hub);
    // A file at the log's end that names KeyAuthAt alone, as a release
    // that carried only KeyAuthAt wrote it: KeyAuthAt keeps its height,
    // ValidatorAuth is carried from the height after the end.
    std::fs::write(d.join("families-from"), "end 10\n0x0c14 6\n").unwrap();
    let hub = Hub::open(&d).unwrap();
    let from = hub.feed.families_from();
    assert_eq!((from.get(&k), from.get(&keys::family::VALIDATOR_AUTH)), (Some(&6), Some(&11)));
    drop(hub);
    // As if an older release had written 9 and 10: the file still ends at 8.
    std::fs::write(d.join("families-from"), "end 8\n0x0c14 6\n").unwrap();
    let hub = Hub::open(&d).unwrap();
    assert_eq!(hub.feed.families_from().get(&k), Some(&11), "never from a height whose blocks may lack it");
    assert!(Feed::off().families_from().is_empty());
}

/// `/v1/status` gives each later family's first height. A feed read
/// filtered to one from below it is 410 `gone`, with another family named
/// too; from it on, the family's records; unfiltered, or filtered to
/// families the feed always carried, as before.
#[test]
fn a_read_of_a_later_family_from_below_its_first_height_is_gone() {
    let d = old_log("families-gone", 5);
    let hub = Hub::open(&d).unwrap();
    for h in 6..=8 {
        hub.feed.apply(block(h, vec![key_at(h)]));
    }
    let mut v = views_of(&state(), None);
    v.finalized.at.height = 8;
    hub.set_views(v);
    assert_eq!(get(&hub, "/v1/status").json()["data"]["familiesFrom"], json!({ "0x0c12": 6, "0x0c14": 6 }));
    let r = get(&hub, "/v1/feed?from=3&families=0x0c14");
    let body = r.json();
    assert_eq!((r.status, body["error"]["code"].clone()), (410, json!("gone")));
    assert!(body["error"]["message"].as_str().unwrap().contains("from height 6"), "{body}");
    assert_eq!(get(&hub, "/v1/feed?from=5&families=0x0102,0x0c14").status, 410, "with another family too");
    let from6 = ok(&hub, "/v1/feed?from=6&families=0x0c14");
    assert_eq!(heights(&from6), vec![json!(6), json!(7), json!(8)]);
    assert_eq!(from6["data"]["familiesFrom"], json!({ "0x0c12": 6, "0x0c14": 6 }), "in every feed answer");
    assert_eq!(from6["data"]["blocks"][0]["records"][0]["name"], "KeyAuthAt");
    assert_eq!(heights(&ok(&hub, "/v1/feed?from=3")).len(), 6, "unfiltered, as before");
    assert_eq!(heights(&ok(&hub, "/v1/feed?from=3&families=membership")), vec![json!(3), json!(4), json!(5)]);
}
