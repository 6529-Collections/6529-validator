//! 0.31.7, the family pack (several accounts on one install), its
//! groundwork: the node says which account each of its keys serves
//! (`KeyView::account`, `account::key_accounts`), once it has keys of two
//! or more accounts, and every reader picks an account's key by that
//! (`node_api::display::current_key`). The rules, the first that applies:
//! today's list, the newest grant listing the key, its possession proof.
//!
//! Node 3 holds account 3's key and a second key in account 0's
//! authorization beside node 0's: two accounts on one computer. Node 0 has
//! one account and names no key's account (`one_account_unchanged` pins the
//! rest of its answers).

mod common;

use common::*;
use node_api::display::current_key;
use node_api::hex::h32;
use protocol::messages::boundary;

#[test]
fn each_key_names_the_account_it_serves_and_each_account_its_own_key() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let pc = bls("node 3, its key for account 0");
    specs[3].keys.push(pc.clone());
    let net = devnet();
    let mut grants = grants_for(&net, &ids[1..], &keys[1..]);
    grants.push(grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&pc, 1)]));
    let mut sim = Sim::new("family-keys", specs, ids.clone(), grants);
    sim.run_until(after_final(D0) + 600, 900);
    let st = sim.node(3).status_api().status();
    let of = |k: &keys::bls::SecretKey| st.keys.iter().find(|v| v.key.key_id == h32(&kid(k))).expect("a key of node 3");
    let (a0, a3) = (ids[0].wallet.to_string(), ids[3].wallet.to_string());
    assert_eq!(of(&keys[3]).account.as_deref(), Some(a3.as_str()), "today's list counts it for account 3");
    assert_eq!(of(&pc).account.as_deref(), Some(a0.as_str()), "and the PC's key for account 0");
    // Each account's key, whichever comes first in the list.
    let current = |a: &str| current_key(&st.keys, Some(a)).map(|k| k.key.key_id.clone());
    assert_eq!(current(&a0), Some(h32(&kid(&pc))));
    assert_eq!(current(&a3), Some(h32(&kid(&keys[3]))));
    // The status names one of them as its account, as before.
    let named = st.account.as_ref().expect("an account").address.clone();
    assert!(named == a0 || named == a3, "{named}");
    // Node 0 has one account: no key names it.
    let one = sim.node(0).status_api().status();
    assert!(one.keys.iter().all(|k| k.account.is_none()), "{:?}", one.keys);
}

/// A key the newest grant of its account lists from a later day, not on
/// today's list yet, serves that account by the second rule.
#[test]
fn a_key_authorized_from_a_later_day_serves_that_account_already() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let pc = bls("node 3, its key for account 0 from later");
    specs[3].keys.push(pc.clone());
    let net = devnet();
    let mut grants = grants_for(&net, &ids, &keys);
    grants.push(grant(&net, &ids[0], 2, cutoff_number(D0 + 1), &[(&keys[0], 1), (&pc, 1)]));
    let mut sim = Sim::new("family-keys-later", specs, ids.clone(), grants);
    sim.run_until(after_final(D0) + 600, 900);
    let st = sim.node(3).status_api().status();
    let v = st.keys.iter().find(|v| v.key.key_id == h32(&kid(&pc))).expect("the PC's key");
    assert_ne!(v.standing, node_api::status::STANDING_AUTHORIZED, "not on today's list: {v:?}");
    assert_eq!(v.account.as_deref(), Some(ids[0].wallet.to_string().as_str()));
    let own = st.keys.iter().find(|v| v.key.key_id == h32(&kid(&keys[3]))).expect("account 3's key");
    assert_eq!(own.account.as_deref(), Some(ids[3].wallet.to_string().as_str()));
}

/// The status lists every account where there are two or more: the one it
/// names first, each with its keys here and its record; the account keys of
/// Keys say whose other computers they are on. A key made for an account
/// serves it from then, and a sixth account is refused before any key is
/// made.
#[test]
fn the_status_lists_each_account_and_a_sixth_is_refused() {
    use node_api::ports::ControlError;
    use node_api::status::{ControlCommand, ControlReply};
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    // A sixth account with TDH, no computer of its own.
    ids.push(Identity::new("a sixth account, through a join code or a draft", 1_000));
    let pc = bls("node 3, its key for account 0 beside node 0's");
    specs[3].keys.push(pc.clone());
    // Node 3 makes keys, as an installed node does.
    specs[3].makes_keys = true;
    let net = devnet();
    let mut grants = grants_for(&net, &ids[1..4], &keys[1..]);
    grants.push(grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&pc, 1)]));
    let mut sim = Sim::new("family-accounts", specs, ids.clone(), grants);
    sim.run_until(after_final(D0) + 600, 900);
    let api = sim.node(3).status_api();
    let st = api.status();
    let (a0, a3) = (ids[0].wallet.to_string(), ids[3].wallet.to_string());
    let named = st.account.as_ref().expect("an account").address.clone();
    assert_eq!(st.accounts.len(), 2, "{:?}", st.accounts);
    assert_eq!(st.accounts[0].address, named, "the account the status names first");
    let of = |a: &str| st.accounts.iter().find(|x| x.address == a).expect("listed");
    assert_eq!(of(&a0).keys, vec![h32(&kid(&pc))]);
    assert_eq!(of(&a3).keys, vec![h32(&kid(&keys[3]))]);
    for a in [&a0, &a3] {
        let r = of(a).record.as_ref().expect("its record");
        assert_eq!((r.certificates, r.first_day), (1, Some(D0)), "{a}: D0's final certificate holds its key");
        assert!(of(a).day.is_some(), "{a}: its day");
    }
    // Keys: node 0's key is account 0's, on another computer.
    let v = api.keys();
    let cloud = v.account_keys.iter().find(|k| k.key_id == h32(&kid(&keys[0]))).expect("node 0's key");
    assert_eq!(cloud.account.as_deref(), Some(a0.as_str()));
    // Node 0, one account: no list.
    assert!(sim.node(0).status_api().status().accounts.is_empty());
    // Three more accounts: five, the most; the sixth is refused, and no key made.
    let make = |a: String| api.control(ControlCommand::GenerateKey { label: None, account: Some(a) });
    let fresh: Vec<String> = (1..=4u8).map(|n| format!("0x{}", format!("{n:02x}").repeat(20))).collect();
    for a in [ids[1].wallet.to_string(), fresh[0].clone()] {
        let key = match make(a.clone()) {
            Ok(ControlReply::Key { key }) => key,
            other => panic!("a key for {a}: {other:?}"),
        };
        assert_eq!(key.account.as_deref(), Some(a.as_str()), "made for {a}");
    }
    // At four, two pages add one each at once: one is the fifth, the other
    // refused (the cap is checked under the lock that makes the key).
    let before = api.keys().keys.len();
    let both: Vec<_> = std::thread::scope(|s| {
        let go: Vec<_> = [&fresh[1], &fresh[2]].map(|a| s.spawn(move || make(a.clone()))).into_iter().collect();
        go.into_iter().map(|t| t.join().expect("a thread")).collect()
    });
    let made = both.iter().filter(|r| matches!(r, Ok(ControlReply::Key { .. }))).count();
    let refused = both
        .iter()
        .filter(|r| matches!(r, Err(ControlError::Refused(w)) if w.contains("the most for one computer")))
        .count();
    assert_eq!((made, refused), (1, 1), "{both:?}");
    assert_eq!(api.keys().keys.len(), before + 1, "one key made");
    let before = api.keys().keys.len();
    match make(fresh[3].clone()) {
        Err(ControlError::Refused(why)) => assert!(why.contains("the most for one computer"), "{why}"),
        other => panic!("a sixth account: {other:?}"),
    }
    assert_eq!(api.keys().keys.len(), before, "no key made");
    // Nor through a key made with no account, then its join code or an
    // authorization drafted for a sixth: both refused before
    // its possession proof; its code for an account here is made.
    let sixth = ids[4].wallet.to_string();
    let Ok(ControlReply::Key { key: loose }) = api.control(ControlCommand::GenerateKey { label: None, account: None })
    else {
        panic!("a key with no account")
    };
    let most = |r: Result<ControlReply, ControlError>| match r {
        Err(ControlError::Refused(why)) => why.contains("the most for one computer"),
        other => panic!("refused as a sixth: {other:?}"),
    };
    assert!(most(api.control(ControlCommand::KeyCode { key_id: loose.key_id.clone(), account: sixth.clone() })));
    let draft = ControlCommand::DraftGrant {
        account: sixth.clone(),
        auth_version: None,
        keys: vec![(loose.key_id.clone(), 1)],
        keep_current: None,
    };
    assert!(most(api.control(draft)));
    let code = ControlCommand::KeyCode { key_id: loose.key_id.clone(), account: a0.clone() };
    assert!(matches!(api.control(code), Ok(ControlReply::KeyCode { .. })), "its code for an account here");
    // Another key for an account already here is no sixth.
    assert!(matches!(make(a0.clone()), Ok(ControlReply::Key { .. })));
    sim.step();
    let st = api.status();
    assert_eq!(st.accounts.len(), 5, "{:?}", st.accounts.iter().map(|a| &a.address).collect::<Vec<_>>());
    let made = st.keys.iter().find(|k| k.key.account.as_deref() == Some(fresh[0].as_str())).expect("the key made");
    assert_eq!(made.account.as_deref(), Some(fresh[0].as_str()), "it serves the account it was made for");
    // A key retired keeps its days in its account's record: the second
    // account's key that signed D0 goes, a newer key keeps it here.
    let (second, signed) = if named == a0 { (&a3, kid(&keys[3])) } else { (&a0, kid(&pc)) };
    assert!(matches!(make(second.clone()), Ok(ControlReply::Key { .. })));
    assert_eq!(api.control(ControlCommand::RetireKey { key_id: h32(&signed) }), Ok(ControlReply::Ok));
    sim.step();
    let st = api.status();
    let it = st.accounts.iter().find(|x| &x.address == second).expect("still listed, by its newer key");
    assert!(!it.keys.contains(&h32(&signed)), "the retired key isn't one of its keys");
    let r = it.record.as_ref().expect("its record");
    assert_eq!((r.certificates, r.first_day), (1, Some(D0)), "the retired key's day stays its account's");
}

/// A proof made since this start counts toward the most accounts before
/// the key list shows it (the key list stays as rc.26's until a
/// restart). At four accounts a key with no
/// account gets a join code for a fifth: the status still lists four and
/// the key names no account, and a sixth is refused on every path: a key
/// made for it, a join code, a draft.
#[test]
fn a_proof_made_since_the_start_counts_toward_the_most() {
    use node_api::ports::ControlError;
    use node_api::status::{ControlCommand, ControlReply};
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    specs[3].makes_keys = true;
    let fifth = Identity::new("a fifth account, through a join code", 1_000);
    let sixth = Identity::new("a sixth account, refused", 1_000);
    ids.push(fifth.clone());
    ids.push(sixth.clone());
    let net = devnet();
    let mut sim = Sim::new("family-proofs", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    sim.run_until(after_final(D0) + 600, 900);
    let api = sim.node(3).status_api();
    let make = |a: Option<String>| api.control(ControlCommand::GenerateKey { label: None, account: a });
    // Three more accounts, keys made for them: four.
    for n in 1..=3u8 {
        assert!(matches!(make(Some(format!("0x{}", format!("{n:02x}").repeat(20)))), Ok(ControlReply::Key { .. })));
    }
    sim.step();
    assert_eq!(api.status().accounts.len(), 4);
    let loose = |api: &dyn node_api::ports::StatusApi| match api
        .control(ControlCommand::GenerateKey { label: None, account: None })
    {
        Ok(ControlReply::Key { key }) => key,
        other => panic!("a key with no account: {other:?}"),
    };
    let first = loose(api.as_ref());
    let code = ControlCommand::KeyCode { key_id: first.key_id.clone(), account: fifth.wallet.to_string() };
    assert!(matches!(api.control(code), Ok(ControlReply::KeyCode { .. })), "a fifth through a join code");
    sim.step();
    let st = api.status();
    assert_eq!(st.accounts.len(), 4, "the key list as rc.26's: the fifth shows after a restart");
    let held = st.keys.iter().find(|k| k.key.key_id == first.key_id).expect("the key");
    assert_eq!(held.key.account, None, "its account not in the key list yet");
    let most = |r: Result<ControlReply, ControlError>| match r {
        Err(ControlError::Refused(why)) => why.contains("the most for one computer"),
        other => panic!("refused as a sixth: {other:?}"),
    };
    assert!(most(make(Some(sixth.wallet.to_string()))), "a key made for a sixth");
    let second = loose(api.as_ref());
    let code = ControlCommand::KeyCode { key_id: second.key_id.clone(), account: sixth.wallet.to_string() };
    assert!(most(api.control(code)), "a join code for a sixth");
    let draft = ControlCommand::DraftGrant {
        account: sixth.wallet.to_string(),
        auth_version: None,
        keys: vec![(second.key_id.clone(), 1)],
        keep_current: None,
    };
    assert!(most(api.control(draft)), "a draft for a sixth");
    // Another key for the fifth is no sixth.
    assert!(matches!(make(Some(fifth.wallet.to_string())), Ok(ControlReply::Key { .. })));
}

/// A one-account install's Move to another account ("Use this computer for
/// a different account"): its draft makes the new key's proof, and the page
/// still shows one account, as rc.26's did; the other account shows, with
/// the switch, once its wallet's authorization is submitted here.
#[test]
fn a_move_shows_the_other_account_once_its_authorization_is_submitted() {
    use node_api::status::{ControlCommand, ControlReply};
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    specs[3].makes_keys = true;
    let w = Identity::new("the account node 3 moves to", 1_000);
    ids.push(w.clone());
    let net = devnet();
    let mut sim = Sim::new("family-move", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    sim.run_until(after_final(D0) + 600, 900);
    let api = sim.node(3).status_api();
    // The page's Move on one account: a key with no account.
    let Ok(ControlReply::Key { key }) = api.control(ControlCommand::GenerateKey { label: None, account: None }) else {
        panic!("a new key")
    };
    let draft = ControlCommand::DraftGrant {
        account: w.wallet.to_string(),
        auth_version: None,
        keys: vec![(key.key_id.clone(), 1)],
        keep_current: None,
    };
    let Ok(ControlReply::Draft { digest, .. }) = api.control(draft) else { panic!("a draft") };
    sim.step();
    let st = api.status();
    assert!(st.accounts.is_empty(), "drafted: one account, no switch");
    let held = st.keys.iter().find(|k| k.key.key_id == key.key_id).expect("the new key");
    assert_eq!(held.key.account, None, "drafted: the key list as rc.26's");
    let sig = keys::eip712::sign(&w.secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let submit = ControlCommand::SubmitGrant {
        account: w.wallet.to_string(),
        auth_version: 1,
        signature: keys::hex::encode0x(&sig),
    };
    assert!(matches!(api.control(submit), Ok(ControlReply::Grant { .. })), "submitted");
    sim.step();
    let st = api.status();
    let listed: Vec<&str> = st.accounts.iter().map(|a| a.address.as_str()).collect();
    assert_eq!(listed.len(), 2, "submitted: two accounts, the switch: {listed:?}");
    assert_eq!(st.account.map(|a| a.address), Some(ids[3].wallet.to_string()), "the first stays first");
}

/// Authorizes the keys `ids` (`0x` keyIds) for `who`'s account through
/// node `api`, as its page does: drafted, signed by the wallet, submitted
/// here (its first authorization).
fn submit_here(api: &dyn node_api::ports::StatusApi, who: &Identity, ids: &[String]) {
    use node_api::status::{ControlCommand, ControlReply};
    let draft = ControlCommand::DraftGrant {
        account: who.wallet.to_string(),
        auth_version: None,
        keys: ids.iter().map(|id| (id.clone(), 1)).collect(),
        keep_current: None,
    };
    let Ok(ControlReply::Draft { digest, .. }) = api.control(draft) else { panic!("a draft") };
    let sig = keys::eip712::sign(&who.secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let submit = ControlCommand::SubmitGrant {
        account: who.wallet.to_string(),
        auth_version: 1,
        signature: keys::hex::encode0x(&sig),
    };
    assert!(matches!(api.control(submit), Ok(ControlReply::Grant { .. })), "submitted");
}

/// The status's account, the first of its accounts, and how many.
fn first_named(sim: &Sim) -> (Option<String>, Option<String>, usize) {
    let st = sim.node(3).status_api().status();
    (st.account.map(|a| a.address), st.accounts.first().map(|a| a.address.clone()), st.accounts.len())
}

/// The account this computer was set up for stays the first when another
/// is added: a key made here for another account and
/// its grant submitted before the node's next pass, then the days after,
/// once that account's key counts. The status's account and the first of
/// its accounts name it throughout, so the page and the CLI open on it.
#[test]
fn the_account_set_up_first_stays_first_when_another_is_added() {
    use node_api::status::{ControlCommand, ControlReply};
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    specs[3].makes_keys = true;
    let x = Identity::new("an account added to node 3", 1_000);
    ids.push(x.clone());
    let net = devnet();
    let mut sim = Sim::new("family-first", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    sim.run_until(after_final(D0) + 600, 900);
    let first = Some(ids[3].wallet.to_string());
    assert_eq!(first_named(&sim).0, first, "one account: its own");
    let api = sim.node(3).status_api();
    let add = ControlCommand::GenerateKey { label: None, account: Some(x.wallet.to_string()) };
    let made = match api.control(add) {
        Ok(ControlReply::Key { key }) => key,
        other => panic!("a key for the added account: {other:?}"),
    };
    submit_here(api.as_ref(), &x, std::slice::from_ref(&made.key_id));
    sim.step();
    assert_eq!(first_named(&sim), (first.clone(), first.clone(), 2), "right after the add");
    // Past the first day the added account's key counts.
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 900);
    let st = api.status();
    let k = st.keys.iter().find(|k| k.key.key_id == made.key_id).expect("the added key");
    assert_eq!(k.granted_for.as_deref(), Some(x.wallet.to_string().as_str()), "it counts for the added account: {k:?}");
    assert_eq!(first_named(&sim), (first.clone(), first, 2), "once it counts");
}

/// The account set up first stays first on a day it doesn't count while
/// the account added beside it does: out of that day's
/// TDH, its key isn't on the day's list, so own_account names the added
/// one; the status's account and the first of its accounts still name the
/// first, that day and the day after.
#[test]
fn the_first_account_stays_first_on_a_day_it_doesnt_count() {
    use node_api::status::{ControlCommand, ControlReply};
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    specs[3].makes_keys = true;
    // Account 3, node 3's first, has no TDH on D0 + 2. A day's list is
    // resolved with the day before's TDH (driver.rs: day N's weights go to
    // N + 1), so it is off D0 + 3's list and back on D0 + 4's.
    ids[3].out = vec![D0 + 2];
    let x = Identity::new("an account added to node 3, counting alone one day", 1_000);
    ids.push(x.clone());
    let net = devnet();
    let mut sim = Sim::new("family-first-off", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    sim.run_until(after_final(D0) + 600, 900);
    let api = sim.node(3).status_api();
    let add = ControlCommand::GenerateKey { label: None, account: Some(x.wallet.to_string()) };
    let Ok(ControlReply::Key { key: made }) = api.control(add) else { panic!("a key for the added account") };
    submit_here(api.as_ref(), &x, std::slice::from_ref(&made.key_id));
    let first = Some(ids[3].wallet.to_string());
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 900);
    assert_eq!(first_named(&sim), (first.clone(), first.clone(), 2), "both count");
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 900);
    let st = api.status();
    let of = |id: &str| st.keys.iter().find(|k| k.key.key_id == id).expect("a key here").granted_for.clone();
    assert_eq!(of(&h32(&kid(&keys[3]))), None, "the first account's key isn't on D0 + 3's list");
    assert_eq!(of(&made.key_id), Some(x.wallet.to_string()), "the added account's is");
    assert_eq!(first_named(&sim), (first.clone(), first.clone(), 2), "the first stays first that day");
    sim.run_until(boundary(D0 + 4) + 4 * 3600, 900);
    assert_eq!(first_named(&sim), (first.clone(), first, 2), "and the day after");
}

/// Each account here is watched (grant watches cover every account):
/// after an account is added on this computer, an
/// authorization this computer didn't submit, for the added account and
/// then for the one set up first, raises GRANT_CHANGED for that account,
/// naming its wallet; the first account stays the first.
#[test]
fn after_an_add_a_change_to_either_accounts_authorization_is_reported() {
    use node_api::status::{ControlCommand, ControlReply};
    let changed = |sim: &Sim| -> Vec<String> {
        let api = sim.node(3).status_api();
        api.alerts().into_iter().filter(|a| a.code == "GRANT_CHANGED").map(|a| a.message).collect()
    };
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    specs[3].makes_keys = true;
    let x = Identity::new("an account added to node 3, watched", 1_000);
    ids.push(x.clone());
    let net = devnet();
    let mut sim = Sim::new("family-watch", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    sim.run_until(after_final(D0) + 600, 900);
    let api = sim.node(3).status_api();
    let add = ControlCommand::GenerateKey { label: None, account: Some(x.wallet.to_string()) };
    let Ok(ControlReply::Key { key: made }) = api.control(add) else { panic!("a key for the added account") };
    submit_here(api.as_ref(), &x, std::slice::from_ref(&made.key_id));
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 900);
    assert!(changed(&sim).is_empty(), "the add, submitted here, is quiet: {:?}", changed(&sim));
    let short = |w: &Identity| w.wallet.to_string()[..6].to_string();
    // A thief's authorization for the added account, without this
    // computer's key.
    let thief = bls("a thief's key for the added account");
    let copy = grant(&net, &x, 2, cutoff_number(D0 + 3), &[(&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&copy).unwrap();
    }
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 900);
    let a = changed(&sim);
    assert_eq!(a.len(), 1, "the added account's change: {a:?}");
    assert!(a[0].contains(&format!("{}…", short(&x))), "names the added account's wallet: {a:?}");
    // And one for the account set up first, its key copied in beside his.
    let thief = bls("a thief's key for the first account");
    let copy = grant(&net, &ids[3], 2, cutoff_number(D0 + 4), &[(&keys[3], 1), (&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&copy).unwrap();
    }
    sim.run_until(boundary(D0 + 4) + 4 * 3600, 900);
    let a = changed(&sim);
    assert_eq!(a.len(), 2, "both accounts' changes: {a:?}");
    assert!(a.iter().any(|m| m.contains(&format!("{}…", short(&ids[3])))), "names the first account's wallet: {a:?}");
    let (account, listed_first, _) = first_named(&sim);
    let first = Some(ids[3].wallet.to_string());
    assert_eq!(account, first, "the first stays first");
    // Listed first too, unless the thief's authorization left one account.
    assert!(listed_first.is_none() || listed_first == first, "{listed_first:?}");
}

/// The same across a restart that brings another account's key (copied in)
/// and its grant in at the start, before the node's first pass: the
/// account as kept is on disk from before the restart, and stays the first.
#[test]
fn a_restart_that_brings_another_accounts_key_keeps_the_first() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let y = Identity::new("an account whose key is copied into node 3", 1_000);
    ids.push(y.clone());
    let net = devnet();
    let mut sim = Sim::new("family-first-restart", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    sim.run_until(after_final(D0) + 600, 900);
    let first = Some(ids[3].wallet.to_string());
    let ky = bls("a key copied into node 3 for another account");
    sim.kill(3);
    sim.specs[3].keys.push(ky.clone());
    sim.start(3);
    submit_here(sim.node(3).status_api().as_ref(), &y, &[h32(&kid(&ky))]);
    sim.step();
    assert_eq!(first_named(&sim), (first.clone(), first.clone(), 2), "at the start");
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 900);
    let st = sim.node(3).status_api().status();
    let k = st.keys.iter().find(|k| k.key.key_id == h32(&kid(&ky))).expect("the copied key");
    assert_eq!(k.granted_for.as_deref(), Some(y.wallet.to_string().as_str()), "it counts for its account: {k:?}");
    assert_eq!(first_named(&sim), (first.clone(), first, 2), "once it counts");
}

/// One account with two wallets, each authorizing one of this computer's
/// keys: one account before the node knows the
/// account's wallets, when each wallet alone would read as an account of
/// its own, and after. No list, and no key names its account.
#[test]
fn two_wallets_of_one_account_are_one_account() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let second = Identity::new("account 3's second wallet", 0);
    ids[3].joined = vec![(0, second.wallet)];
    let k2 = bls("node 3's key from the account's second wallet");
    specs[3].keys.push(k2.clone());
    let net = devnet();
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    grants.push(grant(&net, &second, 1, cutoff_number(D0 - 1), &[(&k2, 1)]));
    let mut sim = Sim::new("family-two-wallets", specs, ids, grants);
    let one = |sim: &Sim, when: &str| {
        let st = sim.node(3).status_api().status();
        assert!(st.accounts.is_empty(), "{when}: {:?}", st.accounts.iter().map(|a| &a.address).collect::<Vec<_>>());
        assert!(st.keys.iter().all(|k| k.account.is_none()), "{when}: no key names its account");
    };
    sim.step();
    one(&sim, "before the account's wallets are known");
    sim.run_until(after_final(D0) + 600, 900);
    one(&sim, "once they are");
}

/// A key made for an account's second wallet before the node knows which
/// wallets make the account (the page's Add another account, or
/// `validator keygen --account` with it while the validator runs): one
/// account, so the key list names no account for it, as rc.26's, before
/// the wallets are known and after. The state is a
/// new install's first hours: it holds its account's grant (a final block
/// is enough) while its first day's input isn't in yet, so it has computed
/// no day's TDH.
#[test]
fn a_key_for_the_accounts_second_wallet_before_its_wallets_are_known_is_one_account() {
    use node_api::status::{ControlCommand, ControlReply};
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let second = Identity::new("account 3's second wallet, a key made for it", 0);
    ids[3].joined = vec![(0, second.wallet)];
    specs[3].makes_keys = true;
    // Node 3's input waits for its source (a first day's data not in yet):
    // it computes no day until the test lets it.
    let held = specs[3].hold_input.clone();
    held.store(true, std::sync::atomic::Ordering::SeqCst);
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let mut sim = Sim::new("family-second-wallet-key", specs, ids, grants);
    sim.step();
    let api = sim.node(3).status_api();
    let known = |api: &dyn node_api::ports::StatusApi| api.status().account.map(|a| a.wallets_known);
    assert_eq!(known(api.as_ref()), Some(false), "its account, its wallets not known yet (no day computed)");
    let make = ControlCommand::GenerateKey { label: None, account: Some(second.wallet.to_string()) };
    let Ok(ControlReply::Key { key }) = api.control(make) else { panic!("a key for the second wallet") };
    assert_eq!(known(api.as_ref()), Some(false), "still not known when the key is made");
    // The key list as rc.26's: the reply and the list name no account.
    let named = |api: &dyn node_api::ports::StatusApi| {
        let st = api.status();
        let k = st.keys.iter().find(|k| k.key.key_id == key.key_id).expect("the new key").clone();
        (st.accounts.len(), k.key.account, k.account)
    };
    assert_eq!(key.account, None, "the reply: {key:?}");
    assert_eq!(named(api.as_ref()), (0, None, None), "one account, the key names none");
    held.store(false, std::sync::atomic::Ordering::SeqCst);
    sim.run_until(after_final(D0) + 600, 900);
    assert_eq!(known(api.as_ref()), Some(true), "the wallets known now");
    assert_eq!(named(api.as_ref()), (0, None, None), "still one account, and the key names none until a restart");
}
