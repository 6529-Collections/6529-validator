//! GRANT_CHANGED: the authorization that counts for this node's account
//! changed to one this computer didn't submit (`node::grant_watch`).
//!
//! The likeliest theft is the hot wallet that signs the holder's
//! authorizations. Its thief can sign a newer one with this computer's key
//! and possession proof copied in beside a key of his own: the key still
//! counts, so nothing else tells the holder. Then a key of his that signs
//! twice could get the account excluded.

mod common;

use common::*;
use node_api::status::{ControlCommand, ControlReply};
use node_api::types::{Alert, AlertLevel};
use node_api::StatusApi;
use protocol::messages::boundary;

fn changed(api: &dyn StatusApi) -> Vec<Alert> {
    api.alerts().into_iter().filter(|a| a.code == "GRANT_CHANGED").collect()
}

/// The thief's copy, from the holder's own wallet, comes while this
/// computer is off, after D0's window: the watch was kept, so the first
/// day it looks at alerts, names the key he added, and needs the holder.
/// The other accounts' nodes say nothing, and the same authorization the
/// day after adds no second alert.
#[test]
fn a_newer_authorization_with_this_computers_key_copied_in_is_reported() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("grant-watch-copy", specs, ids.clone(), grants_for(&net, &ids, &keys));
    let api = sim.node(3).status_api();
    // D0: the authorization in force is taken as known.
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert!(changed(api.as_ref()).is_empty(), "{:?}", api.alerts());
    // Off after D0's window closed (19:00), so D0 is never looked at again.
    sim.run_until(boundary(D0) + 20 * 3600, 600);
    sim.kill(3);
    let thief = bls("the thief's key");
    let copy = grant(&net, &ids[3], 2, cutoff_number(D0 + 1), &[(&keys[3], 1), (&thief, 1)]);
    for i in 0..3 {
        sim.node(i).import_grant(&copy).unwrap();
    }
    sim.start(3);
    let api = sim.node(3).status_api();
    sim.node(3).import_grant(&copy).unwrap();
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let a = changed(api.as_ref());
    assert_eq!(a.len(), 1, "{a:?}");
    assert_eq!((a[0].level, a[0].cycle_day), (AlertLevel::AL1, Some(D0 + 1)), "{a:?}");
    let code = node_api::hex::key_code(&thief.public_key().to_bytes());
    let wallet = ids[3].wallet.to_string();
    let short = format!("{}…{}", &wallet[..6], &wallet[wallet.len() - 4..]);
    assert_eq!(
        a[0].message,
        format!(
            "Your account's authorization changed, and it wasn't made on this computer. Wallet {short} signed it. It \
             adds key {code} and keeps this computer's key."
        )
    );
    let served = api.status().alerts.into_iter().find(|x| x.code == "GRANT_CHANGED").expect("served");
    assert_eq!(served.needs_you, Some(true), "{served:?}");
    // Today and validator status lead with it (the display lane's day).
    assert_eq!(api.status().day.map(|d| d.state), Some(node_api::display::DayState::GrantChanged));
    // This computer's key still counts and signs: the alert is what tells.
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let o = sim.record(3, D0 + 1);
    let out = o.keys.iter().find(|o| o.key_id == k3).expect("an outcome");
    assert_eq!(out.grant_hash, Some(node_api::hex::h32(&copy.grant_hash(&net.registry_domain))), "{out:?}");
    for i in 0..3 {
        assert!(changed(sim.node(i).status_api().as_ref()).is_empty(), "node {i}");
    }
    // Later the same day, undismissed, he signs again with the same keys:
    // the first change's words stay, the later one added (the third
    // review: replaced, they said only "It lists the same keys", and key T
    // was named nowhere).
    let again = grant(&net, &ids[3], 3, cutoff_number(D0 + 1), &[(&keys[3], 1), (&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&again).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 6 * 3600, 600);
    let a = changed(api.as_ref());
    assert_eq!(a.len(), 1, "{a:?}");
    assert!(
        a[0].message.contains(&format!("adds key {code} and keeps this computer's key."))
            && a[0].message.ends_with("It lists the same keys."),
        "{a:?}"
    );
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    assert_eq!(changed(api.as_ref()).len(), 1, "{:?}", changed(api.as_ref()));
}

/// A computer authorizes its new key for a second account; before it first
/// counts, the thief, who holds that account's wallet, signs a newer one
/// with the key copied in beside his. The first look at the account would
/// have taken the copy as known (the third review); it is compared with
/// this computer's own, submitted the day before, and said.
#[test]
fn a_copy_that_counts_before_this_computers_own_is_reported() {
    // With this computer's key copied in, and (the fifth review) with the
    // thief's key alone: then the account never lists this computer's key,
    // and was never looked at.
    for copied in [true, false] {
        a_thiefs_grant_before_the_first_count(copied);
    }
}

fn a_thiefs_grant_before_the_first_count(copied: bool) {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let extra = bls("a new key for a second account");
    specs[3].keys.push(extra.clone());
    let second = Identity::new("a second account", 1_000);
    ids.push(second.clone());
    let mut sim =
        Sim::new(&format!("grant-watch-first-{copied}"), specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let k = node_api::hex::h32(&kid(&extra));
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: second.wallet.to_string(),
            auth_version: None,
            keys: vec![(k.clone(), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("not a draft")
    };
    let sig = keys::eip712::sign(&second.secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let submitted = api.control(ControlCommand::SubmitGrant {
        account: second.wallet.to_string(),
        auth_version: 1,
        signature: keys::hex::encode0x(&sig),
    });
    assert!(matches!(submitted, Ok(ControlReply::Grant { .. })), "{submitted:?}");
    let thief = bls("the thief's key");
    let listed: Vec<(&keys::bls::SecretKey, u16)> =
        if copied { vec![(&extra, 1), (&thief, 1)] } else { vec![(&thief, 1)] };
    let copy = grant(&net, &second, 2, cutoff_number(D0) + 10, &listed);
    sim.run_until(boundary(D0) + 5 * 3600, 600);
    for i in 0..4 {
        sim.node(i).import_grant(&copy).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let a = changed(api.as_ref());
    assert_eq!(a.len(), 1, "copied {copied}: {a:?}");
    let code = node_api::hex::key_code(&thief.public_key().to_bytes());
    let wallet = second.wallet.to_string();
    let keys_said = if copied {
        format!("It adds key {code} and keeps this computer's key.")
    } else {
        format!("It adds key {code} and removes this computer's key.")
    };
    // The node watches two accounts, so the change names its account.
    let named = format!("This is the account of wallet {}…{}.", &wallet[..6], &wallet[wallet.len() - 4..]);
    assert!(
        a[0].message.contains(&format!("Wallet {}…", &wallet[..6]))
            && a[0].message.ends_with(&format!("{keys_said} {named}")),
        "copied {copied}: {a:?}"
    );
}

/// The thief holds two wallets of the account: the hot one that signs its
/// authorizations, and another. His copy from the hot one is said; the
/// holder removes the hot wallet, so none counts, said too. Then he signs
/// from his other wallet, with his key alone (the fifth review: after none
/// counted the watch had no keys to judge by and kept quiet).
#[test]
fn a_thiefs_second_wallet_after_the_first_is_removed_is_reported() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let hot = Identity::new("the holder's hot wallet", 0);
    let other = Identity::new("another wallet the thief holds", 0);
    ids[3].joined = vec![(0, hot.wallet), (0, other.wallet)];
    ids[3].left = vec![(D0 + 2, hot.wallet)];
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("grant-watch-second-wallet", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let thief = bls("the thief's key");
    let copy = grant(&net, &hot, 2, cutoff_number(D0 + 1), &[(&keys[3], 1), (&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&copy).unwrap();
    }
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    let mut days: Vec<Option<u32>> = changed(api.as_ref()).iter().map(|a| a.cycle_day).collect();
    days.sort();
    assert_eq!(days, vec![Some(D0 + 1), Some(D0 + 3)], "the copy, then none counting: {:?}", changed(api.as_ref()));
    let from_other = grant(&net, &other, 1, cutoff_number(D0 + 4), &[(&thief, 1)]);
    sim.run_until(boundary(D0 + 4), 600);
    for i in 0..4 {
        sim.node(i).import_grant(&from_other).unwrap();
    }
    sim.run_until(boundary(D0 + 5) + 4 * 3600, 600);
    let later: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|a| a.cycle_day > Some(D0 + 3)).collect();
    assert_eq!(later.len(), 1, "{:?}", changed(api.as_ref()));
    let wallet = other.wallet.to_string();
    assert!(later[0].message.contains(&format!("Wallet {}…", &wallet[..6])), "{later:?}");
}

/// A new validator's first authorization, submitted here, counts from the
/// next day. The node restarts the same day, so the account is looked at
/// again before it counts: nothing is said, and it counts the next day
/// (the sixth review: "no authorization counts" to every new holder).
#[test]
fn a_new_holders_first_authorization_says_nothing_before_it_counts() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let extra = bls("a new key for a second account");
    specs[3].keys.push(extra.clone());
    let second = Identity::new("a second account", 1_000);
    ids.push(second.clone());
    let mut sim = Sim::new("grant-watch-new-holder", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let k = node_api::hex::h32(&kid(&extra));
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: second.wallet.to_string(),
            auth_version: None,
            keys: vec![(k.clone(), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("not a draft")
    };
    let sig = keys::eip712::sign(&second.secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { grant_hash, .. } = api
        .control(ControlCommand::SubmitGrant {
            account: second.wallet.to_string(),
            auth_version: 1,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!("not submitted")
    };
    sim.run_until(boundary(D0) + 5 * 3600, 600);
    sim.kill(3);
    sim.start(3);
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    assert!(changed(api.as_ref()).is_empty(), "{:?}", changed(api.as_ref()));
    let o = sim.record(3, D0 + 1);
    let out = o.keys.iter().find(|o| o.key_id == k).expect("an outcome");
    assert_eq!(out.grant_hash.as_deref(), Some(grant_hash.as_str()), "it counts: {out:?}");
}

/// The holder's own change, drafted and submitted on this computer, says
/// nothing; the same change from elsewhere would have.
#[test]
fn an_authorization_submitted_on_this_computer_is_quiet() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("grant-watch-own", specs, ids.clone(), grants_for(&net, &ids, &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: ids[3].wallet.to_string(),
            auth_version: None,
            keys: vec![(k3.clone(), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("not a draft")
    };
    let sig = keys::eip712::sign(&ids[3].secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { grant_hash, .. } = api
        .control(ControlCommand::SubmitGrant {
            account: ids[3].wallet.to_string(),
            auth_version: 2,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!("not submitted")
    };
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    // It counts by then, and nothing was said.
    let o = sim.record(3, D0 + 3);
    let out = o.keys.iter().find(|o| o.key_id == k3).expect("an outcome");
    assert_eq!(out.grant_hash.as_deref(), Some(grant_hash.as_str()), "{out:?}");
    assert!(changed(api.as_ref()).is_empty(), "{:?}", changed(api.as_ref()));
}

/// "That was me" (the page) and `validator alert dismiss` (the CLI) are the
/// node's Acknowledge: the alert stays in the record and no longer needs
/// the holder. A later change of the same day needs them again: the day's
/// alert is raised afresh, never left acknowledged under new words.
#[test]
fn a_dismissed_alert_comes_back_for_a_later_change_of_the_same_day() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("grant-watch-dismiss", specs, ids.clone(), grants_for(&net, &ids, &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let other = bls("another computer of the holder");
    let first = grant(&net, &ids[3], 2, cutoff_number(D0 + 1), &[(&keys[3], 1), (&other, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&first).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let id = format!("GRANT_CHANGED:{}", D0 + 1);
    assert!(api.status().alerts.iter().any(|a| a.id == id), "{:?}", api.status().alerts);
    let raised = api.status().alerts.iter().find(|a| a.id == id).map(|a| a.raised_unix);
    let ack = |raised_unix| api.control(ControlCommand::Acknowledge { id: id.clone(), raised_unix });
    // A page or a terminal that read an older raise is refused.
    assert!(ack(raised.map(|r| r - 1)).is_err(), "raised again since: refused");
    assert!(matches!(ack(raised), Ok(ControlReply::Ok)));
    assert!(api.status().alerts.iter().all(|a| a.code != "GRANT_CHANGED"), "dismissed: {:?}", api.status().alerts);
    let day = api.status().day.map(|d| d.state);
    assert!(
        day.is_some() && day != Some(node_api::display::DayState::GrantChanged),
        "dismissed, the day's own: {day:?}"
    );
    let kept = changed(api.as_ref());
    assert!(kept.len() == 1 && kept[0].acknowledged, "in the record: {kept:?}");
    // The same day, a newer one the holder didn't make.
    let thief = bls("the thief's key");
    let second = grant(&net, &ids[3], 3, cutoff_number(D0 + 1), &[(&keys[3], 1), (&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&second).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 6 * 3600, 600);
    let open: Vec<_> = api.status().alerts.into_iter().filter(|a| a.id == id).collect();
    assert_eq!(open.len(), 1, "needs the holder again: {:?}", changed(api.as_ref()));
    assert_eq!(open[0].needs_you, Some(true), "{open:?}");
    assert_eq!(api.status().day.map(|d| d.state), Some(node_api::display::DayState::GrantChanged), "leads again");
    let code = node_api::hex::key_code(&thief.public_key().to_bytes());
    assert!(open[0].message.contains(&format!("adds key {code}")), "{open:?}");
    // The page or terminal still showing the first raise can't dismiss
    // the second unread.
    assert!(ack(raised).is_err(), "the first raise's time no longer dismisses it");
    assert!(api.status().alerts.iter().any(|a| a.id == id));
}

/// A computer with keys in two accounts watches both: the thief's copy in
/// either account is reported (the review: one watch per node missed the
/// other account).
#[test]
fn a_computer_with_keys_in_two_accounts_watches_both() {
    for target in 0..2 {
        let (mut specs, mut ids, keys) = equal(4, 1_000);
        let net = devnet();
        let extra = bls("the second account's key");
        specs[3].keys.push(extra.clone());
        let second = Identity::new("a second account", 1_000);
        ids.push(second.clone());
        let mut grants = grants_for(&net, &ids[..4], &keys);
        grants.push(grant(&net, &second, 1, cutoff_number(D0 - 1), &[(&extra, 1)]));
        let mut sim = Sim::new(&format!("grant-watch-two-{target}"), specs, ids.clone(), grants);
        let api = sim.node(3).status_api();
        sim.run_until(boundary(D0) + 4 * 3600, 600);
        assert!(changed(api.as_ref()).is_empty(), "{:?}", api.alerts());
        let thief = bls("the thief's key");
        let (holder, key) = if target == 0 { (&ids[3], &keys[3]) } else { (&second, &extra) };
        let copy = grant(&net, holder, 2, cutoff_number(D0 + 1), &[(key, 1), (&thief, 1)]);
        for i in 0..4 {
            sim.node(i).import_grant(&copy).unwrap();
        }
        sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
        let a = changed(api.as_ref());
        assert_eq!(a.len(), 1, "account {target}: {a:?}");
        let wallet = holder.wallet.to_string();
        assert!(a[0].message.contains(&format!("Wallet {}…", &wallet[..6])), "account {target}: {a:?}");
    }
}

/// The holder's hot wallet, which signs the account's authorizations, is
/// stolen. The thief's copy is reported; the holder removes the wallet from
/// the consolidation, so the account splits in two: the cold wallet's, and
/// the stolen wallet alone, whose authorization is the thief's and still
/// lists this computer's key. The watch goes on as the holder's account,
/// which has no authorization now and says so, naming the wallet that
/// left. The thief's later changes of the stolen wallet's authorization say
/// nothing here (the review: the watch followed the stolen wallet). The
/// stolen wallet holds more TDH than the rest, and its part is left because
/// its only wallet is a suspect.
#[test]
fn after_the_holder_removes_a_stolen_wallet_the_watch_stays_with_the_holder() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut hot = Identity::new("the holder's hot wallet", 5_000);
    ids[3].joined = vec![(0, hot.wallet)];
    // Removed by the holder on D0 + 1: in D0 + 2's TDH on its own.
    ids[3].left = vec![(D0 + 2, hot.wallet)];
    hot.from = D0 + 2;
    ids.push(hot.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("grant-watch-split", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert!(changed(api.as_ref()).is_empty(), "{:?}", api.alerts());
    let thief = bls("the thief's key");
    let copy = grant(&net, &hot, 2, cutoff_number(D0 + 1), &[(&keys[3], 1), (&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&copy).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    assert_eq!(changed(api.as_ref()).len(), 1, "the copy: {:?}", changed(api.as_ref()));
    // D0 + 3 is the first day weighed with the split (D0 + 2's TDH).
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    let gone: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|a| a.cycle_day == Some(D0 + 3)).collect();
    assert_eq!(gone.len(), 1, "{:?}", changed(api.as_ref()));
    // Said as a split, each part by its wallets: the stolen wallet's part
    // still lists this computer's key (the thief's copy).
    let short = |w: &str| format!("{}…{}", &w[..6], &w[w.len() - 4..]);
    let (hot_s, cold_s) = (short(&hot.wallet.to_string()), short(&ids[3].wallet.to_string()));
    let m = &gone[0].message;
    assert!(
        m.starts_with("Your account split on")
            && m.contains(&format!("one of wallet {hot_s}"))
            && m.contains(&format!("one of wallet {cold_s}"))
            && m.contains(&format!("This computer's key counts for the one of wallet {hot_s}.")),
        "{gone:?}"
    );
    // The holder's part has none counting, said in the split's words (the
    // review: they read as if all was well).
    assert!(m.ends_with(&format!("No authorization counts for the one of wallet {cold_s}.")), "{gone:?}");
    // Days later the thief changes the stolen wallet's authorization,
    // this computer's key still in it: not the holder's account, never a
    // new one of this node (the second review: it became one the day after
    // the split, and every change of the thief's led Today).
    let later = grant(&net, &hot, 3, cutoff_number(D0 + 5), &[(&keys[3], 1), (&thief, 1)]);
    sim.run_until(boundary(D0 + 5), 600);
    for i in 0..4 {
        sim.node(i).import_grant(&later).unwrap();
    }
    sim.run_until(boundary(D0 + 6) + 4 * 3600, 600);
    let after: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|a| a.cycle_day > Some(D0 + 3)).collect();
    assert!(after.is_empty(), "the stolen wallet's account is not watched: {after:?}");
}

/// The account has two authorizations: an older one from the cold wallet
/// and the newer one from the hot wallet, which counts when this computer
/// first looks (as on an upgrade). The thief, holding the hot wallet,
/// voids it, so the cold wallet's counts again. A step back, naming the
/// hot wallet whose one stopped counting (the fourth review: the watch
/// never saw the older one count, so it named the cold wallet as the
/// change's signer).
#[test]
fn an_older_authorization_counting_again_names_the_wallet_whose_one_stopped() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let hot = Identity::new("the holder's hot wallet", 0);
    ids[3].joined = vec![(0, hot.wallet)];
    let mut grants = grants_for(&net, &ids, &keys);
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 1) + 5, &[(&keys[3], 1)]));
    let mut sim = Sim::new("grant-watch-back", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert!(changed(api.as_ref()).is_empty(), "{:?}", api.alerts());
    let thief = bls("the thief's key");
    let void = grant(&net, &hot, 1, cutoff_number(D0 + 1) + 10, &[(&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&void).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let a = changed(api.as_ref());
    assert_eq!(a.len(), 1, "{a:?}");
    let short = |w: &str| format!("{}…{}", &w[..6], &w[w.len() - 4..]);
    assert_eq!(
        a[0].message,
        format!(
            "Your account's authorization changed back to an earlier one, which wallet {} signed. The one after it, \
             which wallet {} signed, no longer counts.",
            short(&ids[3].wallet.to_string()),
            short(&hot.wallet.to_string())
        )
    );
}

/// The thief voids the holder's newest authorization, submitted here, by
/// signing a second one of its version from the stolen wallet. His names
/// the newest block, after the day's cutoff, as wallets do; it voids the
/// version all the same, so no authorization counts. Said, naming the
/// wallet (the second review: only grants up to the cutoff were looked at,
/// so the holder's own was the latest and it was quiet).
#[test]
fn a_thief_voiding_the_holders_authorization_is_reported() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("grant-watch-void", specs, ids.clone(), grants_for(&net, &ids, &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: ids[3].wallet.to_string(),
            auth_version: None,
            keys: vec![(k3.clone(), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("not a draft")
    };
    let sig = keys::eip712::sign(&ids[3].secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { grant_hash, .. } = api
        .control(ControlCommand::SubmitGrant {
            account: ids[3].wallet.to_string(),
            auth_version: 2,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!("not submitted")
    };
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let o = sim.record(3, D0 + 1);
    let out = o.keys.iter().find(|o| o.key_id == k3).expect("an outcome");
    assert_eq!(out.grant_hash.as_deref(), Some(grant_hash.as_str()), "the holder's own counts: {out:?}");
    assert!(changed(api.as_ref()).is_empty(), "{:?}", changed(api.as_ref()));
    let thief = bls("the thief's key");
    let void = grant(&net, &ids[3], 2, cutoff_number(D0 + 1) + 10, &[(&thief, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&void).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 6 * 3600, 600);
    let a: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|a| a.cycle_day == Some(D0 + 1)).collect();
    assert_eq!(a.len(), 1, "{:?}", changed(api.as_ref()));
    let wallet = ids[3].wallet.to_string();
    assert!(
        a[0].message.starts_with("Your account has no authorization that counts from")
            && a[0].message.contains(&format!("Wallet {}…", &wallet[..6])),
        "{a:?}"
    );
}

/// The one-link attack (the identity design's row 15): the thief, holding
/// wallet A of {A, B, C}, revokes A's pair with B and links A to C again,
/// so the day splits into {A, C} and {B}. Nothing tells the holder's part
/// from the thief's: the larger one is his. The split is said, each part
/// by its wallets, and both parts are watched: the thief's later change in
/// {A, C} is said, and so is one in {B}, each naming its part (the review:
/// only the thief's part, the larger, proved nothing new).
#[test]
fn a_one_link_attack_is_said_and_both_parts_are_watched() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut b = Identity::new("the holder's wallet B", 300);
    let c = Identity::new("the holder's wallet C", 0);
    // ids[3] is wallet A, the hot wallet that signs the authorizations.
    ids[3].joined = vec![(0, b.wallet), (0, c.wallet)];
    // From D0 + 1's TDH: {A, C} and {B}.
    ids[3].left = vec![(D0 + 1, b.wallet)];
    b.from = D0 + 1;
    ids.push(b.clone());
    let mut sim = Sim::new("grant-watch-one-link", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert!(changed(api.as_ref()).is_empty(), "{:?}", api.alerts());
    // D0 + 2 is the first day weighed with the split.
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    let split: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|a| a.cycle_day == Some(D0 + 2)).collect();
    assert_eq!(split.len(), 1, "{:?}", changed(api.as_ref()));
    let short = |w: &keys::Address| {
        let s = w.to_string();
        format!("{}…{}", &s[..6], &s[s.len() - 4..])
    };
    let m = &split[0].message;
    assert!(m.starts_with("Your account split on"), "{m}");
    assert!(m.contains(&format!("one of wallet {}", short(&b.wallet))), "{m}");
    assert!(m.contains(&short(&ids[3].wallet)) && m.contains(&short(&c.wallet)), "{m}");
    // The thief signs a newer authorization in his part, his key beside
    // this computer's: said, as the part is watched.
    let thief = bls("the thief's key");
    let copy = grant(&net, &ids[3], 2, cutoff_number(D0 + 3), &[(&keys[3], 1), (&thief, 1)]);
    sim.run_until(boundary(D0 + 3), 600);
    for i in 0..4 {
        sim.node(i).import_grant(&copy).unwrap();
    }
    sim.run_until(boundary(D0 + 4) + 4 * 3600, 600);
    let later: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|a| a.cycle_day > Some(D0 + 2)).collect();
    assert_eq!(later.len(), 1, "{:?}", changed(api.as_ref()));
    let code = node_api::hex::key_code(&thief.public_key().to_bytes());
    assert!(later[0].message.contains(&format!("adds key {code}")), "{later:?}");
    let mut ac = [ids[3].wallet, c.wallet];
    ac.sort();
    let named = format!("This is the account of wallets {} and {}.", short(&ac[0]), short(&ac[1]));
    assert!(later[0].message.ends_with(&named), "{later:?}");
    // The holder authorizes a new key from B on another computer: said in
    // {B}, which is watched as well.
    let fresh = bls("the holder's new key");
    let holders = grant(&net, &b, 1, cutoff_number(D0 + 5), &[(&fresh, 1)]);
    sim.run_until(boundary(D0 + 5), 600);
    for i in 0..4 {
        sim.node(i).import_grant(&holders).unwrap();
    }
    sim.run_until(boundary(D0 + 6) + 4 * 3600, 600);
    let in_b: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|a| a.cycle_day > Some(D0 + 4)).collect();
    assert_eq!(in_b.len(), 1, "{:?}", changed(api.as_ref()));
    assert!(in_b[0].message.contains(&format!("Wallet {} signed it.", short(&b.wallet))), "{in_b:?}");
    assert!(in_b[0].message.ends_with(&format!("This is the account of wallet {}.", short(&b.wallet))), "{in_b:?}");
}

/// After a one-link attack ({A, C} and {B}) and the thief's change in
/// {A, C}, the holder links C back to B: {A} and {B, C}. {B, C} is one
/// account to watch, not two: the holder's new authorization from B, which
/// counts the same day, is said once (the second review: the split watch of
/// {A, C} and the watch of {B} both went on as {B, C} that day, and each
/// said it).
#[test]
fn a_part_linked_back_after_an_attack_is_watched_once() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut b = Identity::new("the holder's wallet B", 300);
    let c = Identity::new("the holder's wallet C", 0);
    // ids[3] is wallet A, which signs the authorizations.
    ids[3].joined = vec![(0, b.wallet), (0, c.wallet)];
    // From D0 + 1's TDH: {A, C} and {B}; from D0 + 5's: {A} and {B, C}.
    ids[3].left = vec![(D0 + 1, b.wallet), (D0 + 5, c.wallet)];
    b.from = D0 + 1;
    b.joined = vec![(D0 + 5, c.wallet)];
    ids.push(b.clone());
    let mut sim = Sim::new("grant-watch-link-back", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    assert_eq!(changed(api.as_ref()).len(), 1, "the split: {:?}", changed(api.as_ref()));
    // The thief's change in {A, C}: said, wallet A suspected.
    let thief = bls("the thief's key");
    let his = grant(&net, &ids[3], 2, cutoff_number(D0 + 3), &[(&keys[3], 1), (&thief, 1)]);
    sim.run_until(boundary(D0 + 3), 600);
    for i in 0..4 {
        sim.node(i).import_grant(&his).unwrap();
    }
    sim.run_until(boundary(D0 + 4) + 4 * 3600, 600);
    assert_eq!(changed(api.as_ref()).len(), 2, "the thief's change: {:?}", changed(api.as_ref()));
    // The holder links C back to B and authorizes a new key from B, which
    // counts from the same day.
    let fresh = bls("the holder's new key");
    let holders = grant(&net, &b, 1, cutoff_number(D0 + 5) + 10, &[(&fresh, 1)]);
    sim.run_until(boundary(D0 + 5) + 5 * 3600, 600);
    for i in 0..4 {
        sim.node(i).import_grant(&holders).unwrap();
    }
    sim.run_until(boundary(D0 + 6) + 4 * 3600, 600);
    let back: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|x| x.cycle_day == Some(D0 + 6)).collect();
    assert_eq!(back.len(), 1, "{:?}", changed(api.as_ref()));
    let m = &back[0].message;
    let s = b.wallet.to_string();
    let signed = format!("Wallet {}…{} signed it.", &s[..6], &s[s.len() - 4..]);
    assert!(m.contains("Your account split on"), "{m}");
    assert_eq!(m.matches(&signed).count(), 1, "{m}");
    // Named by its part, as the split was said beside it (the fourth
    // review).
    let mut bc = [b.wallet, c.wallet];
    bc.sort();
    let short = |w: &keys::Address| {
        let s = w.to_string();
        format!("{}…{}", &s[..6], &s[s.len() - 4..])
    };
    let named = format!("{signed} It adds key");
    assert!(m.contains(&named), "{m}");
    assert!(m.contains(&format!("This is the account of wallets {} and {}.", short(&bc[0]), short(&bc[1]))), "{m}");
}

/// The anchor attack (row 14): the thief links wallet A of {A, B, C} to a
/// fresh wallet T, so the day splits into {A, T} and {B, C}. The split is
/// said, and both parts are watched: a change the thief makes in {A, T}
/// later is said.
#[test]
fn an_anchor_attack_is_said_and_both_parts_are_watched() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let c = Identity::new("the holder's wallet C", 0);
    let mut a = Identity::new("the holder's hot wallet A", 10);
    let t = Identity::new("the thief's fresh wallet T", 0);
    // ids[3] is wallet B, the account's cold wallet; A signs the
    // authorizations.
    ids[3].joined = vec![(0, a.wallet), (0, c.wallet)];
    ids[3].left = vec![(D0 + 1, a.wallet)];
    a.from = D0 + 1;
    a.joined = vec![(D0 + 1, t.wallet)];
    ids.push(a.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &a, 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("grant-watch-anchor", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert!(changed(api.as_ref()).is_empty(), "{:?}", api.alerts());
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    let split: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|x| x.cycle_day == Some(D0 + 2)).collect();
    assert_eq!(split.len(), 1, "{:?}", changed(api.as_ref()));
    assert!(split[0].message.starts_with("Your account split on"), "{split:?}");
    // The thief's later change in {A, T}: said.
    let thief = bls("the thief's key");
    let his = grant(&net, &a, 2, cutoff_number(D0 + 3), &[(&thief, 1)]);
    sim.run_until(boundary(D0 + 3), 600);
    for i in 0..4 {
        sim.node(i).import_grant(&his).unwrap();
    }
    sim.run_until(boundary(D0 + 4) + 4 * 3600, 600);
    let later: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|x| x.cycle_day > Some(D0 + 2)).collect();
    assert_eq!(later.len(), 1, "{:?}", changed(api.as_ref()));
    let s = a.wallet.to_string();
    assert!(later[0].message.contains(&format!("Wallet {}…", &s[..6])), "{later:?}");
    let short = |w: &keys::Address| {
        let s = w.to_string();
        format!("{}…{}", &s[..6], &s[s.len() - 4..])
    };
    let mut at = [a.wallet, t.wallet];
    at.sort();
    let named = format!("This is the account of wallets {} and {}.", short(&at[0]), short(&at[1]));
    assert!(later[0].message.ends_with(&named), "{later:?}");
}

/// The holder's own change, made on another computer, is alerted and never
/// dismissed, so its wallet B stays a suspect. Days later the holder
/// removes wallet D, sold: {A, B} and {D}. One suspect doesn't leave the
/// holder's part (the review: only {D} was watched from then, for good), so
/// a thief's later change from wallet A is said, naming its part.
#[test]
fn a_part_with_one_old_suspect_is_still_watched() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let b = Identity::new("the holder's wallet B", 0);
    let mut d = Identity::new("the wallet D the holder sold", 300);
    // ids[3] is wallet A, which signs the authorizations.
    ids[3].joined = vec![(0, b.wallet), (0, d.wallet)];
    // From D0 + 2's TDH: {A, B} and {D}.
    ids[3].left = vec![(D0 + 2, d.wallet)];
    d.from = D0 + 2;
    ids.push(d.clone());
    let mut sim = Sim::new("grant-watch-old-suspect", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert!(changed(api.as_ref()).is_empty(), "{:?}", api.alerts());
    // The holder's own, from B on another computer, this computer's key
    // kept: alerted, never dismissed.
    let holders = grant(&net, &b, 1, cutoff_number(D0 + 1), &[(&keys[3], 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&holders).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    assert_eq!(changed(api.as_ref()).len(), 1, "{:?}", changed(api.as_ref()));
    // D0 + 3 is the first day weighed with the split.
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    let split: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|x| x.cycle_day == Some(D0 + 3)).collect();
    assert_eq!(split.len(), 1, "{:?}", changed(api.as_ref()));
    assert!(split[0].message.starts_with("Your account split on"), "{split:?}");
    // A thief with wallet A signs a newer one, his key beside this
    // computer's.
    let thief = bls("the thief's key");
    let his = grant(&net, &ids[3], 2, cutoff_number(D0 + 4), &[(&keys[3], 1), (&thief, 1)]);
    sim.run_until(boundary(D0 + 4), 600);
    for i in 0..4 {
        sim.node(i).import_grant(&his).unwrap();
    }
    sim.run_until(boundary(D0 + 5) + 4 * 3600, 600);
    let later: Vec<Alert> = changed(api.as_ref()).into_iter().filter(|x| x.cycle_day > Some(D0 + 3)).collect();
    assert_eq!(later.len(), 1, "{:?}", changed(api.as_ref()));
    let code = node_api::hex::key_code(&thief.public_key().to_bytes());
    assert!(later[0].message.contains(&format!("adds key {code}")), "{later:?}");
    assert!(later[0].message.contains("This is the account of wallets"), "{later:?}");
}
