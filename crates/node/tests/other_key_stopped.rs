//! rc.27 (setup list item 5): when an account has keys on more than one
//! computer, each computer's validator raises OTHER_KEY_STOPPED when one of
//! the account's keys on another computer stops signing
//! (`node_api::other_keys`): it signed day L, and missed the first day after
//! it whose FINAL STRONG certificate and roster this computer recorded. One
//! alert per stop, about L, kept across restarts; it ends only on what is
//! known (a newer signature, the key off today's roster, or gone from the
//! account), never because a day stops being known; and nothing is raised
//! or cleared before today's roster resolves.
//!
//! Node 3 holds account 3's key and a second key in account 0's
//! authorization, beside node 0's (the cloud computer): to node 3, node 0's
//! key is its account's key on another computer, and to node 0, node 3's.

mod common;

use common::*;
use keys::bls::SecretKey;
use node_api::hex::{h32, key_code};
use node_api::other_keys::{short_date, OTHER_KEY_STOPPED};
use node_api::ports::{BookKind, Network, Store, TopicKind};
use node_api::status::{ControlCommand, ControlReply};
use node_api::types::Alert;
use protocol::ce::TopLevel;
use protocol::messages::{boundary, Evidence, Grant, Vote};

/// The four accounts, node 3 with the PC's key in account 0, a tenth of its
/// share (so either computer off leaves a STRONG day: 3,100 or 2,900 of
/// 4,000): the sim, the accounts, their keys, the PC's key and account 0's
/// grant.
fn two_computers(tag: &str) -> (Sim, Vec<Identity>, Vec<SecretKey>, SecretKey, Grant) {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let pc = bls("node 3, the PC's key for account 0");
    specs[3].keys.push(pc.clone());
    let net = devnet();
    let mut grants = grants_for(&net, &ids[1..], &keys[1..]);
    let g0 = grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 9), (&pc, 1)]);
    grants.push(g0.clone());
    let sim = Sim::new(tag, specs, ids.clone(), grants);
    (sim, ids, keys, pc, g0)
}

/// Node `i`'s open OTHER_KEY_STOPPED alerts.
fn stopped(sim: &Sim, i: usize) -> Vec<Alert> {
    sim.node(i).status_api().status().alerts.into_iter().filter(|a| a.code == OTHER_KEY_STOPPED).collect()
}

fn ids(a: &[Alert]) -> Vec<String> {
    a.iter().map(|x| x.id.clone()).collect()
}

fn id(day: u32) -> String {
    format!("{OTHER_KEY_STOPPED}:{day}")
}

fn words(code: &str, since: u32) -> String {
    format!("Your validator {code} on another computer hasn't signed since {}.", short_date(since))
}

/// 0.31.7, the family pack: node 3 signs for two accounts (account 3, and
/// account 0 with the PC's key), so its words say whose key stopped: account
/// 0's, by its short address. Node 0, with one account, keeps rc.27's.
fn words_for(code: &str, account: &Identity, since: u32) -> String {
    let w = account.wallet.to_string();
    format!(
        "Your validator {code} for {}…{} on another computer hasn't signed since {}.",
        &w[..6],
        &w[w.len() - 4..],
        short_date(since)
    )
}

fn code(k: &SecretKey) -> String {
    key_code(&k.public_key().to_bytes())
}

/// The cloud computer stops after D0 + 1. Nothing while D0 + 2 isn't final;
/// then one alert that it hasn't signed since D0 + 1, naming its key, that
/// needs the holder; the same one alert days later and across a restart;
/// none on an account with one computer; and it ends once the cloud
/// computer is back and signs.
#[test]
fn another_computers_key_that_stops_raises_one_alert_until_it_signs_again() {
    let (mut sim, accounts, keys, _, _) = two_computers("other-key-stopped");
    let cloud = h32(&kid(&keys[0]));
    sim.run_until(after_final(D0 + 1) + 600, 900);
    assert!(stopped(&sim, 3).is_empty(), "both signed D0 and D0 + 1");
    sim.kill(0);
    // D0 + 2's signing time is over, its certificate not final yet.
    sim.run_until(boundary(D0 + 2) + 19 * 3600 + 600, 900);
    assert!(stopped(&sim, 3).is_empty(), "D0 + 2 isn't final yet");
    sim.run_until(after_final(D0 + 2) + 600, 900);
    let a = stopped(&sim, 3);
    assert_eq!(ids(&a), vec![id(D0 + 1)], "{a:?}");
    assert_eq!(a[0].message, words_for(&code(&keys[0]), &accounts[0], D0 + 1));
    assert_eq!(a[0].keys.iter().map(|k| k.key_id.to_lowercase()).collect::<Vec<_>>(), vec![cloud.clone()]);
    assert_eq!(a[0].needs_you, Some(true));
    assert!(stopped(&sim, 1).is_empty(), "account 1 runs on one computer");
    // Two more days stopped: still the one alert.
    sim.run_until(after_final(D0 + 4) + 600, 900);
    let later = stopped(&sim, 3);
    assert_eq!(ids(&later), vec![id(D0 + 1)], "never one a day");
    assert_eq!((later[0].message.clone(), later[0].raised_unix), (a[0].message.clone(), a[0].raised_unix));
    // A restart: held as it was, from the first moment.
    sim.kill(3);
    sim.start(3);
    sim.step();
    let back = stopped(&sim, 3);
    assert_eq!(ids(&back), vec![id(D0 + 1)], "after a restart");
    assert_eq!((back[0].message.clone(), back[0].raised_unix), (a[0].message.clone(), a[0].raised_unix));
    // The cloud computer back: it signs D0 + 5, and the alert ends.
    sim.start(0);
    sim.run_until(after_final(D0 + 5) + 600, 900);
    let v = sim.node(3).status_api().keys();
    let k = v.account_keys.iter().find(|k| k.key_id.eq_ignore_ascii_case(&cloud)).expect("the cloud key");
    assert!(k.signed_days.contains(&(D0 + 5)), "{k:?}");
    assert!(stopped(&sim, 3).is_empty(), "it signs again");
}

/// The other way round: node 3 stops. Node 0 says the PC's key hasn't
/// signed since D0 + 1; node 3, back, never says anything of its own keys;
/// and node 0's alert ends once the PC signs again.
#[test]
fn the_cloud_computer_says_so_of_the_pc_and_the_pc_never_of_its_own_key() {
    let (mut sim, _, _, pc, _) = two_computers("other-key-pc-stops");
    sim.run_until(after_final(D0 + 1) + 600, 900);
    sim.kill(3);
    sim.run_until(after_final(D0 + 2) + 600, 900);
    let a = stopped(&sim, 0);
    assert_eq!(ids(&a), vec![id(D0 + 1)]);
    assert_eq!(a[0].message, words(&code(&pc), D0 + 1));
    sim.start(3);
    sim.run_until(after_final(D0 + 3) + 600, 900);
    assert!(stopped(&sim, 3).is_empty(), "never about its own keys");
    assert!(stopped(&sim, 0).is_empty(), "the PC signed D0 + 3");
}

/// The holder takes the stopped key out of the account: until the new
/// authorization counts the key still counts, and the alert stays; once it
/// no longer counts, the alert ends.
#[test]
fn a_stopped_key_that_leaves_the_account_ends_its_alert() {
    let (mut sim, ids, keys, pc, _) = two_computers("other-key-left");
    sim.run_until(after_final(D0 + 1) + 600, 900);
    sim.kill(0);
    sim.run_until(after_final(D0 + 2) + 600, 900);
    assert_eq!(stopped(&sim, 3).len(), 1);
    // #2 lists the PC's key alone.
    let api = sim.node(3).status_api();
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: ids[0].wallet.to_string(),
            auth_version: None,
            keys: vec![(h32(&kid(&pc)), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("a draft")
    };
    let sig = keys::eip712::sign(&ids[0].secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { effective_from_day, .. } = api
        .control(ControlCommand::SubmitGrant {
            account: ids[0].wallet.to_string(),
            auth_version: 2,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!("a grant")
    };
    assert!(effective_from_day > D0 + 2, "{effective_from_day}");
    sim.run_until(boundary(effective_from_day) - 1800, 900);
    assert_eq!(stopped(&sim, 3).len(), 1, "the key still counts until #2 does");
    sim.run_until(boundary(effective_from_day) + 12 * 3600, 900);
    let v = sim.node(3).status_api().keys();
    assert!(v.account_keys.iter().all(|k| !k.key_id.eq_ignore_ascii_case(&h32(&kid(&keys[0])))), "it left");
    assert!(stopped(&sim, 3).is_empty(), "the key left the account: the alert ends");
}

/// The judge's ruling (rc.27): a day not known here is never a miss, and
/// doesn't hide a real stop. Nodes 0 and 1 off after D0: D0 + 1 is final
/// with 2,100 of 4,000 signed, never STRONG, so not known here; nothing.
/// Node 1 back: D0 + 2 is STRONG and the cloud key missed it, the first day
/// known after its last signature: it hasn't signed since D0, never a word
/// of D0 + 1.
#[test]
fn a_weak_day_is_never_a_miss_and_the_next_known_day_shows_the_stop() {
    let (mut sim, accounts, keys, _, _) = two_computers("other-key-weak");
    sim.run_until(after_final(D0) + 600, 900);
    sim.kill(0);
    sim.kill(1);
    sim.run_until(after_final(D0 + 1) + 600, 900);
    assert!(stopped(&sim, 3).is_empty(), "D0 + 1 isn't STRONG");
    sim.start(1);
    sim.run_until(after_final(D0 + 2) + 600, 900);
    let cloud = h32(&kid(&keys[0]));
    let v = sim.node(3).status_api().keys();
    let k = v.account_keys.iter().find(|k| k.key_id.eq_ignore_ascii_case(&cloud)).expect("the cloud key");
    assert_eq!((k.days_from, k.days_to), (Some(D0 + 2), Some(D0 + 2)), "D0 + 2 known, D0 + 1 not: {k:?}");
    let a = stopped(&sim, 3);
    assert_eq!(ids(&a), vec![id(D0)], "{a:?}");
    assert_eq!(a[0].message, words_for(&code(&keys[0]), &accounts[0], D0));
}

/// Something known ends an alert, never something forgotten. The cloud
/// computer stops after D0 + 1; ten days on, D0 + 1 has left the cycles in
/// memory, and as the record of who signed drops it after 45 days, node 3
/// loses every day of the cloud key's (its signatures and its misses): the
/// alert stays, about D0 + 1.
#[test]
fn an_alert_stays_when_its_days_are_no_longer_known() {
    let (mut sim, _, keys, _, _) = two_computers("other-key-forgotten");
    sim.run_until(after_final(D0 + 1) + 600, 900);
    sim.kill(0);
    sim.run_until(after_final(D0 + 10) + 600, 900);
    assert_eq!(ids(&stopped(&sim, 3)), vec![id(D0 + 1)]);
    sim.kill(3);
    let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    let mut settings: serde_json::Value =
        serde_json::from_slice(&store.book(BookKind::Settings).unwrap().expect("settings")).unwrap();
    let cloud = h32(&kid(&keys[0]));
    for book in ["signers", "signers_missed"] {
        if let Some(m) = settings[book].as_object_mut() {
            m.remove(&cloud);
        }
    }
    store.put_book(BookKind::Settings, &serde_json::to_vec(&settings).unwrap()).unwrap();
    drop(store);
    sim.start(3);
    sim.run_until(after_final(D0 + 11) + 600, 900);
    assert_eq!(ids(&stopped(&sim, 3)), vec![id(D0 + 1)], "kept on nothing known");
}

/// A double vote of the cloud key on D0 + 1 excludes account 0: from then
/// its keys are on no roster, and no day of theirs is a miss. Over the nine
/// days after (past the cycles memory keeps), at every day's start before
/// today's roster resolves, and across a restart, nothing is raised.
#[test]
fn a_barred_key_never_raises_at_a_days_start_or_after_a_restart() {
    let (mut sim, _, keys, _, g0) = two_computers("other-key-barred");
    let net = devnet();
    sim.run_until(boundary(D0 + 1) + 3600, 600);
    let gh = g0.grant_hash(&net.registry_domain);
    let one = raw_vote(&keys[0], D0 + 1, [0x11; 32], gh, &net);
    let two = raw_vote(&keys[0], D0 + 1, [0x22; 32], gh, &net);
    let e = Evidence::new(one, two).unwrap();
    SimNet { i: 1, bus: sim.bus.clone() }.publish(TopicKind::Evidence, e.encode().unwrap()).unwrap();
    // D0 + 1, the void day: the key's votes are void, so its final
    // certificate lacks the key while today's roster still counts it (the
    // bar starts on D0 + 2). The record holds the day as a miss; the void
    // keeps it from being one, so nothing is raised.
    let void_final = after_final(D0 + 1) + 1800;
    for t in (boundary(D0 + 1) + 3600 + 900..=void_final).step_by(900) {
        sim.run_until(t, 900);
        assert!(stopped(&sim, 3).is_empty(), "at {t}: {:?}", stopped(&sim, 3));
    }
    let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    let settings: serde_json::Value =
        serde_json::from_slice(&store.book(BookKind::Settings).unwrap().expect("settings")).unwrap();
    drop(store);
    let missed = &settings["signers_missed"][&h32(&kid(&keys[0]))];
    assert!(missed.as_array().is_some_and(|d| d.contains(&serde_json::json!(D0 + 1))), "recorded: {missed}");
    for t in (void_final + 900..=after_final(D0 + 10)).step_by(900) {
        sim.run_until(t, 900);
        assert!(stopped(&sim, 3).is_empty(), "at {t}: {:?}", stopped(&sim, 3));
    }
    sim.kill(3);
    sim.start(3);
    for t in (after_final(D0 + 10) + 900..=boundary(D0 + 11) + 6 * 3600).step_by(300) {
        sim.run_until(t, 300);
        assert!(stopped(&sim, 3).is_empty(), "after the restart, at {t}: {:?}", stopped(&sim, 3));
    }
}

/// A vote of `sk` for `day` and `root`, signed outside its signer (a
/// double vote's second half).
fn raw_vote(sk: &SecretKey, day: u32, root: [u8; 32], grant_hash: [u8; 32], net: &node_api::NetworkParams) -> Vote {
    let class = keys::digests::SourceClass::Verified;
    let raw = blst::min_pk::SecretKey::from_bytes(keys::test_utils::secret_bytes(sk).as_ref()).unwrap();
    let digest = keys::digests::vote_digest(&net.network_id, day, &root, class);
    let signature = keys::bls::Signature::from_bytes(&raw.sign(&digest, keys::bls::SIG_DST, &[]).compress()).unwrap();
    Vote { cycle_day: day, cycle_root: root, source_class: class, key_id: kid(sk), grant_hash, signature }
}
