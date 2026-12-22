//! B90: an account's cloud computers, authorized in #1 and again in #2
//! (which added a PC's key and counts from the next day), showed "Watcher"
//! and "No signing days yet" on the PC's Keys page, though they had signed
//! since #1's day. The PC's node now says, for each key of its account,
//! since when it has been listed without a break, the days it signed, and
//! where its daily report says it runs.

mod common;

use common::*;
use node_api::hex::h32;
use node_api::status::{ControlCommand, ControlReply, KeysView, STANDING_AUTHORIZED, STANDING_LATER};
use protocol::messages::boundary;

fn account_key<'a>(v: &'a KeysView, key: &str) -> &'a node_api::status::AccountKeyView {
    v.account_keys.iter().find(|k| k.key_id.eq_ignore_ascii_case(key)).expect("the account's other key")
}

#[test]
fn the_pc_sees_its_accounts_other_computers_signing_since_their_first_authorization() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 3 is the PC: its second key joins account 0, whose version 1
    // lists node 0's key (the cloud computer).
    let pc = bls("node 3, the PC's key for account 0");
    specs[3].keys.push(pc.clone());
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("account-keys", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    let api = sim.node(3).status_api();
    let (cloud, pc_id) = (h32(&kid(&keys[0])), h32(&kid(&pc)));
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: ids[0].wallet.to_string(),
            auth_version: None,
            keys: vec![(cloud.clone(), 1), (pc_id.clone(), 1)],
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
    assert_eq!(effective_from_day, D0 + 1);

    // Before #2 counts: the PC's key waits for it; the cloud computer signs
    // under #1, and the PC holds D0's certificate with its signature.
    sim.run_until(after_final(D0), 900);
    let v = api.keys();
    let own = v.keys.iter().find(|k| k.key.key_id.eq_ignore_ascii_case(&pc_id)).unwrap();
    assert_eq!(own.standing, STANDING_LATER);
    assert_eq!((own.counts_from_day, own.listed_since_day), (Some(D0 + 1), Some(D0 + 1)));
    assert!(v.account_keys.iter().all(|k| !k.key_id.eq_ignore_ascii_case(&pc_id)), "its own keys are not listed");
    let k = account_key(&v, &cloud);
    assert_eq!(k.standing, STANDING_AUTHORIZED);
    // #1's day: the network's first (the sim's grants count from D0 - 1).
    let first = k.counts_from_day.expect("#1's day");
    assert!(first <= D0);
    assert_eq!((k.listed_since_day, k.listed_since_settled), (Some(first), Some(true)));
    assert!(k.days_from.is_some_and(|d| d <= D0), "{k:?}");
    assert!(k.signed_days.contains(&D0), "{k:?}");
    // The cloud computer sees the PC's key as authorized for the next day,
    // with no day signed yet, and knows D0's signers.
    let cloud_view = sim.node(0).status_api().keys();
    let p = account_key(&cloud_view, &pc_id);
    assert_eq!(
        (p.standing.as_str(), p.counts_from_day, p.listed_since_day),
        (STANDING_LATER, Some(D0 + 1), Some(D0 + 1))
    );
    assert!(p.days_from.is_some_and(|d| d <= D0) && p.signed_days.is_empty(), "{p:?}");

    // Once #2 counts, the authorization behind the standing is #2, but the
    // cloud computer has been listed since #1's day all along.
    sim.run_until(after_final(D0 + 1), 900);
    let v = api.keys();
    let k = account_key(&v, &cloud);
    assert_eq!(k.standing, STANDING_AUTHORIZED);
    assert_eq!(k.counts_from_day, Some(D0 + 1), "#2's day");
    assert_eq!((k.listed_since_day, k.listed_since_settled), (Some(first), Some(true)), "never #2's day");
    assert!(k.signed_days.contains(&D0) && k.signed_days.contains(&(D0 + 1)), "{k:?}");
    let own = v.keys.iter().find(|k| k.key.key_id.eq_ignore_ascii_case(&pc_id)).unwrap();
    assert_eq!(own.standing, STANDING_AUTHORIZED);
    assert_eq!(own.listed_since_day, Some(D0 + 1));
    // The PC's key signs D0 + 1, and its daily report says where it runs.
    let cloud_view = sim.node(0).status_api().keys();
    let p = account_key(&cloud_view, &pc_id);
    assert_eq!((p.standing.as_str(), p.listed_since_day), (STANDING_AUTHORIZED, Some(D0 + 1)));
    assert_eq!(p.signed_days, vec![D0 + 1], "{p:?}");
    assert_eq!(p.place.as_ref().map(|x| x.cycle_day), Some(D0 + 1), "{p:?}");
    let status = api.status();
    let mine = status.keys.iter().find(|k| k.key.key_id.eq_ignore_ascii_case(&h32(&kid(&keys[3])))).unwrap();
    assert_eq!(mine.listed_since_day, Some(first), "node 3's first key, account 3's since its #1");
}

/// rc.26 (owner): the Network page said where the account's cloud
/// computers run, and Keys named them in generic words. Keys now says where
/// a key runs from what the Network page's members show of it: the same
/// newest signed report, and the same data center reached directly.
#[test]
fn keys_say_where_another_computer_runs_as_the_network_page_does() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 3's second key is in account 0's authorization beside node 0's.
    let pc = bls("node 3, the PC's key for account 0");
    specs[3].keys.push(pc.clone());
    let net = devnet();
    let mut grants = grants_for(&net, &ids[1..], &keys[1..]);
    grants.push(grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&pc, 1)]));
    let mut sim = Sim::new("account-keys-place", specs, ids.clone(), grants);
    sim.run_until(after_final(D0 + 1), 900);
    sim.node(3).refresh_peers();
    sim.step();
    let api = sim.node(3).status_api();
    let cloud = h32(&kid(&keys[0]));
    let v = api.keys();
    let k = account_key(&v, &cloud);
    let m = api.network().members.expect("node 3 holds a roster");
    let machine = m
        .accounts
        .iter()
        .flat_map(|a| &a.machines)
        .find(|x| x.key_id.eq_ignore_ascii_case(&cloud))
        .expect("the cloud key on the Network page");
    let r = machine.report.as_ref().expect("its newest signed report");
    let p = k.place.as_ref().expect("Keys says where it runs");
    // The two name a kind of place and a continent in their own forms
    // ("Rack" and "rack", "NorthAmerica" and "NORTH_AMERICA").
    let norm = |s: &Option<String>| {
        s.as_deref().map(|x| x.chars().filter(char::is_ascii_alphabetic).collect::<String>().to_ascii_uppercase())
    };
    assert_eq!(
        (p.cycle_day, norm(&p.infrastructure), norm(&p.continent)),
        (r.cycle_day, norm(&r.infrastructure), norm(&r.continent)),
        "{k:?} {machine:?}"
    );
    if r.country.is_some() {
        assert_eq!(p.country, r.country);
    }
    assert_eq!(k.link_place, machine.place, "the data center reached directly, in the Network page's words");
}

/// rc.26 (pages audit): Keys and Today took a day as signed by another key
/// of the account from any certificate this node held of it, or from the
/// key's own report that it signed. Node 0 signs another result on D0 + 1:
/// its report says it signed, but the day's final certificate, the
/// heaviest, lacks it. The day is known and isn't one it signed.
#[test]
fn another_key_signed_a_day_only_if_the_final_certificate_holds_it() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let pc = bls("node 3, the PC's key for account 0");
    specs[3].keys.push(pc.clone());
    specs[0] = specs[0].clone().faults(&format!("wrong_root_days = [{}]", D0 + 1));
    let net = devnet();
    let mut grants = grants_for(&net, &ids[1..], &keys[1..]);
    grants.push(grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&pc, 1)]));
    let mut sim = Sim::new("account-keys-final-only", specs, ids.clone(), grants);
    sim.run_until(after_final(D0 + 1) + 3600, 900);
    let api = sim.node(3).status_api();
    let cloud = h32(&kid(&keys[0]));
    // What node 3 holds of D0 + 1: node 0's report that it signed.
    let held = api.cycle(D0 + 1).expect("the day").reports;
    assert!(held.iter().any(|(k, status, _)| k.eq_ignore_ascii_case(&cloud) && status == "SIGNED"), "{held:?}");
    let v = api.keys();
    let k = account_key(&v, &cloud);
    assert!(k.signed_days.contains(&D0), "D0's final certificate holds it: {k:?}");
    assert!(!k.signed_days.contains(&(D0 + 1)), "D0 + 1's final certificate lacks it: {k:?}");
    assert!(k.days_from.is_some_and(|d| d <= D0 + 1), "the day is known, so the page says not signed: {k:?}");
    assert!(k.days_to.is_some_and(|d| d > D0), "D0 + 1 is known: {k:?}");
}

/// rc.26 (third judge): a computer off two days and back the next morning,
/// before or after it holds those days' final certificates. The node says
/// the newest day whose signers it knows (`days_to`): every day from
/// `days_from` to it is one it holds the final certificate of, so the
/// account's other key, which signed every day, signed each of them, and
/// no day after it, today's included, is taken as known.
#[test]
fn a_computer_back_after_two_days_off_knows_only_the_days_it_holds() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let pc = bls("node 3, the PC's key for account 0");
    specs[3].keys.push(pc.clone());
    let net = devnet();
    let mut grants = grants_for(&net, &ids[1..], &keys[1..]);
    grants.push(grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&pc, 1)]));
    let mut sim = Sim::new("account-keys-back", specs, ids.clone(), grants);
    sim.run_until(after_final(D0) + 3600, 900);
    // Off D0 + 1 and D0 + 2, back in the morning of D0 + 3.
    sim.kill(3);
    sim.run_until(boundary(D0 + 3) + 3600, 900);
    sim.start(3);
    let cloud = h32(&kid(&keys[0]));
    let check = |sim: &Sim, when: &str| {
        let v = sim.node(3).status_api().keys();
        let k = account_key(&v, &cloud);
        let (from, to) = (k.days_from.expect(when), k.days_to.expect(when));
        assert!(from <= to && to < D0 + 3, "{when}: today's final certificate isn't formed yet: {k:?}");
        for d in from..=to {
            assert!(k.signed_days.contains(&d), "{when}: day {d} is known here, and node 0 signed it: {k:?}");
        }
        assert!(k.signed_days.contains(&D0), "{when}: {k:?}");
    };
    sim.run_until(boundary(D0 + 3) + 3600 + 600, 300);
    check(&sim, "just back");
    sim.run_until(boundary(D0 + 3) + 8 * 3600, 900);
    check(&sim, "hours later");
}

/// rc.26 (Network judge): a sure first signature is kept in the settings
/// book, so the words about the key stay the same once the days before it
/// leave the record of who signed (45 days on), and across a restart.
#[test]
fn a_sure_first_signature_is_kept() {
    use node_api::ports::{BookKind, Store};
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("account-keys-first-kept", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1) + 3600, 900);
    let id = h32(&kid(&keys[3]));
    let mine = |sim: &Sim| {
        sim.node(3).status_api().status().keys.into_iter().find(|k| k.key.key_id.eq_ignore_ascii_case(&id)).unwrap()
    };
    let k = mine(&sim);
    assert!(k.first_signed_sure, "{k:?}");
    let first = k.first_signed_day.expect("it signed");
    sim.kill(3);
    let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    let mut settings: serde_json::Value =
        serde_json::from_slice(&store.book(BookKind::Settings).unwrap().expect("settings")).unwrap();
    assert_eq!(
        settings["first_signed_sure"][&id].as_u64(),
        Some(u64::from(first)),
        "{}",
        settings["first_signed_sure"]
    );
    // The record of who signed holds none of its days any more.
    settings.as_object_mut().unwrap().insert("signers".into(), serde_json::json!({}));
    store.put_book(BookKind::Settings, &serde_json::to_vec(&settings).unwrap()).unwrap();
    drop(store);
    sim.start(3);
    sim.run_until(after_final(D0 + 1) + 2 * 3600, 900);
    let k = mine(&sim);
    assert!(k.first_signed_sure && k.first_signed_day == Some(first), "kept: {k:?}");
}

/// rc.26 (fourth judge): rc.25's record of who signed took any FINAL
/// certificate's signers. D0 + 1 is final with two of four signed, never
/// STRONG; an upgraded node whose record holds it drops the day once, and
/// keeps D0, which was STRONG.
#[test]
fn an_upgrade_drops_a_day_rc25_recorded_from_a_weak_certificate() {
    use node_api::ports::{BookKind, Store};
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("account-keys-weak-day", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0 + 1) - 1800, 900);
    sim.kill(1);
    sim.kill(2);
    sim.run_until(after_final(D0 + 1) + 600, 900);
    sim.start(1);
    sim.start(2);
    sim.run_until(after_final(D0 + 1) + 3600, 900);
    let k0 = h32(&kid(&keys[0]));
    let book = |sim: &Sim| {
        let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
        let s: serde_json::Value =
            serde_json::from_slice(&store.book(BookKind::Settings).unwrap().expect("settings")).unwrap();
        s
    };
    sim.kill(3);
    let mut settings = book(&sim);
    let days = |s: &serde_json::Value| -> Vec<u64> {
        s["signers"][&k0].as_array().map(|a| a.iter().filter_map(|d| d.as_u64()).collect()).unwrap_or_default()
    };
    assert!(days(&settings).contains(&u64::from(D0)), "D0 was STRONG: {}", settings["signers"]);
    assert!(!days(&settings).contains(&u64::from(D0 + 1)), "rc.26 records no weak day: {}", settings["signers"]);
    // As rc.25 left it: the weak day recorded, never checked.
    settings["signers"][&k0].as_array_mut().expect("key 0's days").push(serde_json::json!(D0 + 1));
    let obj = settings.as_object_mut().unwrap();
    obj.remove("signers_checked");
    obj.remove("signers_trusted_from");
    let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    store.put_book(BookKind::Settings, &serde_json::to_vec(&settings).unwrap()).unwrap();
    drop(store);
    sim.start(3);
    sim.run_until(after_final(D0 + 1) + 2 * 3600, 900);
    sim.kill(3);
    let settings = book(&sim);
    assert_eq!(settings["signers_checked"], serde_json::json!(true), "{settings}");
    assert!(days(&settings).contains(&u64::from(D0)), "{}", settings["signers"]);
    assert!(!days(&settings).contains(&u64::from(D0 + 1)), "the weak day leaves: {}", settings["signers"]);
}
