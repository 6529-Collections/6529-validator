//! rc.26: Keys after a wallet leaves the holder's account (`node::account`).
//!
//! A tester's wallet left his account. Its old authorizations still listed
//! this computer's keys: Keys named that wallet as the account, the account's
//! authorization was the departed wallet's (its authVersion was higher),
//! "Sign again" went nowhere, and the node raised a note about the old key
//! every day. The node now names the account by its current wallets, says
//! which wallets left and which keys they still list, and stops the daily
//! note about a key only they list.

mod common;

use common::*;
use node_api::hex::h32;
use node_api::ports::{BookKind, Store};
use node_api::status::{ControlCommand, ControlReply, KeyView, StatusSnapshot, STANDING_AUTHORIZED};
use node_api::StatusApi;
use protocol::messages::boundary;

fn key<'a>(st: &'a StatusSnapshot, id: &str) -> Option<&'a KeyView> {
    st.keys.iter().find(|k| k.key.key_id.eq_ignore_ascii_case(id))
}

/// Notes about this computer's keys not counting, with the keys they name.
fn notes(api: &dyn StatusApi) -> Vec<(String, Vec<String>)> {
    api.alerts()
        .into_iter()
        .filter(|a| ["NO_TDH", "NOT_COUNTED", "NOT_GRANTED"].contains(&a.code.as_str()))
        .map(|a| (a.id, a.keys.into_iter().map(|k| k.key_id).collect()))
        .collect()
}

/// The holder's account holds two wallets. The second ("hot") authorized
/// an old key of this computer; the main wallet then authorized its new
/// key, which counts. The old key's authorization was replaced through
/// another wallet of the account, so no daily note is raised about it. The
/// hot wallet leaves the account, and afterwards signs an authorization
/// with no keys. The account stays the main wallet's, with its
/// authorization; the hot wallet is named as one that left; the old key is
/// listed only by it, and it can be retired.
#[test]
fn a_wallet_that_left_never_stands_for_the_account() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let hot = Identity::new("the holder's hot wallet", 0);
    ids[3].joined = vec![(0, hot.wallet)];
    ids[3].left = vec![(D0 + 1, hot.wallet)];
    let old = bls("node 3's old key");
    specs[3].keys.push(old.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    // The hot wallet's #1 lists the old key; the main wallet's #1, on a
    // later block, lists the new one: the account's authorization.
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 2), &[(&old, 1)]));
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    let (new_id, old_id) = (h32(&kid(&keys[3])), h32(&kid(&old)));

    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let st = api.status();
    let a = st.account.as_ref().expect("an account");
    assert_eq!(a.address, ids[3].wallet.to_string(), "the wallet of the account's authorization");
    assert!(a.departed.is_empty(), "nobody left yet: {a:?}");
    // While the hot wallet is in the account, its grant is replaced by the
    // main wallet's: the old key is no longer listed, and is no wallet's
    // that left; no note is raised about it day after day.
    let o = key(&st, &old_id).expect("the old key");
    assert!(o.unlisted && !o.departed_only && o.departed_wallets.is_empty(), "{o:?}");
    assert!(
        notes(api.as_ref()).iter().all(|(_, ks)| !ks.iter().any(|k| k.eq_ignore_ascii_case(&old_id))),
        "{:?}",
        notes(api.as_ref())
    );

    // The hot wallet leaves; afterwards it signs an authorization with no
    // keys, numbered above the main wallet's.
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let revoke = grant(&net, &hot, 2, cutoff_number(D0 + 1), &[]);
    for i in 0..4 {
        sim.node(i).import_grant(&revoke).unwrap();
    }
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    let st = api.status();
    let a = st.account.as_ref().expect("an account");
    assert_eq!(a.address, ids[3].wallet.to_string());
    assert!(a.wallets_known && !a.wallets.contains(&hot.wallet.to_string()), "{a:?}");
    assert_eq!(a.departed, vec![hot.wallet.to_string()]);
    let g = a.account_grant.as_ref().expect("the account's authorization");
    assert_eq!((g.account.as_str(), g.auth_version), (ids[3].wallet.to_string().as_str(), 1));
    // The departed wallet's empty authorization stops nothing here: the
    // day's state is the account's, never "stopped".
    let day = st.day.expect("the day");
    assert_ne!(day.state, node_api::display::DayState::Ended, "{day:?}");
    let new = key(&st, &new_id).expect("the new key");
    assert_eq!(new.standing, STANDING_AUTHORIZED);
    assert!(new.departed_wallets.is_empty() && !new.departed_only, "{new:?}");
    let o = key(&st, &old_id).expect("the old key");
    assert_eq!(o.departed_wallets, vec![hot.wallet.to_string()], "{o:?}");
    assert!(o.departed_only, "{o:?}");
    // No note about the old key: the earlier one cleared, and none is raised
    // for the days after.
    assert!(
        notes(api.as_ref()).iter().all(|(_, ks)| !ks.iter().any(|k| k.eq_ignore_ascii_case(&old_id))),
        "{:?}",
        notes(api.as_ref())
    );
    // The Keys page's account keys are the main wallet's: the old key isn't
    // another computer's.
    assert!(api.keys().account_keys.iter().all(|k| !k.key_id.eq_ignore_ascii_case(&old_id)));

    // Retired: gone from this computer's keys, and the account stays.
    assert_eq!(api.control(ControlCommand::RetireKey { key_id: old_id.clone() }), Ok(ControlReply::Ok));
    sim.run_until(boundary(D0 + 2) + 5 * 3600, 600);
    let st = api.status();
    assert!(key(&st, &old_id).is_none());
    assert_eq!(st.account.as_ref().map(|a| a.address.clone()), Some(ids[3].wallet.to_string()));
    let left: Vec<_> = notes(api.as_ref()).into_iter().filter(|(id, _)| !id.starts_with("NOT_GRANTED")).collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The hot wallet authorized the key that counts now, and the main wallet
/// authorized it again later. Once the hot wallet leaves, the key that
/// counts is said to be listed by a wallet that left (Keys offers a new
/// key), and it is never one to retire. The holder replaces it with a new
/// key from the main wallet: once that counts, the old key is listed only
/// by the wallet that left, which stays known as one that left, and the
/// old key can be retired.
#[test]
fn the_key_that_counts_is_said_to_be_listed_by_a_wallet_that_left() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let hot = Identity::new("the holder's hot wallet", 0);
    ids[3].joined = vec![(0, hot.wallet)];
    ids[3].left = vec![(D0 + 1, hot.wallet)];
    let fresh = bls("node 3's new key");
    specs[3].keys.push(fresh.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 2), &[(&keys[3], 1)]));
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet-lists-key", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    let (id, fresh_id) = (h32(&kid(&keys[3])), h32(&kid(&fresh)));
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    let st = api.status();
    let k = key(&st, &id).expect("the key");
    assert_eq!(k.standing, STANDING_AUTHORIZED, "{k:?}");
    assert_eq!(k.departed_wallets, vec![hot.wallet.to_string()], "{k:?}");
    assert!(!k.departed_only, "the account's authorization lists it: {k:?}");
    let a = st.account.as_ref().expect("an account");
    assert_eq!(
        (a.address.as_str(), a.departed.clone()),
        (ids[3].wallet.to_string().as_str(), vec![hot.wallet.to_string()])
    );
    // Replace with a new key: the main wallet's #2 lists the new key alone.
    let replace = grant(&net, &ids[3], 2, cutoff_number(D0 + 2), &[(&fresh, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&replace).unwrap();
    }
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    let st = api.status();
    let new = key(&st, &fresh_id).expect("the new key");
    assert_eq!(new.standing, STANDING_AUTHORIZED, "{new:?}");
    assert!(new.departed_wallets.is_empty(), "{new:?}");
    let old = key(&st, &id).expect("the old key");
    assert!(old.granted_for.is_none(), "{old:?}");
    assert_eq!(old.departed_wallets, vec![hot.wallet.to_string()], "still known as one that left: {old:?}");
    assert!(old.departed_only, "{old:?}");
    assert_eq!(st.account.as_ref().map(|a| a.departed.clone()), Some(vec![hot.wallet.to_string()]));
    assert!(
        api.alerts().iter().all(|a| !a.keys.iter().any(|k| k.key_id.eq_ignore_ascii_case(&id))),
        "no note about the old key: {:?}",
        api.alerts()
    );
}

/// The wallets whose authorizations were submitted here are recorded.
/// A key of this computer that counts for an account holding none of them
/// is said (a warning; it still signs). Before any is recorded, nothing is.
#[test]
fn a_key_counting_for_an_account_this_computer_does_not_know_is_said() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let other = Identity::new("an account this computer never authorized for", 1_000);
    ids.push(other.clone());
    let second = bls("node 3's second key");
    specs[3].keys.push(second.clone());
    let mut sim = Sim::new("unknown-account", specs, ids.clone(), grants_for(&net, &ids[..4], &keys));
    let api = sim.node(3).status_api();
    let second_id = h32(&kid(&second));
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    // Nothing submitted here yet: every account is the one it knows.
    assert!(api.status().keys.iter().all(|k| k.unknown_account.is_none()));
    // The holder authorizes from this computer: its wallet is recorded.
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: ids[3].wallet.to_string(),
            auth_version: None,
            keys: vec![(h32(&kid(&keys[3])), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("a draft")
    };
    let sig = keys::eip712::sign(&ids[3].secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { .. } = api
        .control(ControlCommand::SubmitGrant {
            account: ids[3].wallet.to_string(),
            auth_version: 2,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!("a grant")
    };
    // Another account lists this computer's second key.
    let listed = grant(&net, &other, 1, cutoff_number(D0), &[(&second, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&listed).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let st = api.status();
    let k = key(&st, &second_id).expect("the second key");
    assert_eq!(k.granted_for.as_deref(), Some(other.wallet.to_string().as_str()), "it counts for the other account");
    assert_eq!(k.unknown_account.as_deref(), Some(other.wallet.to_string().as_str()), "{k:?}");
    let own = key(&st, &h32(&kid(&keys[3]))).expect("the holder's key");
    assert!(own.unknown_account.is_none(), "{own:?}");
    assert_eq!(st.account.as_ref().map(|a| a.address.clone()), Some(ids[3].wallet.to_string()));
}

/// Authorizes `keys` for `wallet`'s account through node 3's own API, as
/// its page or `validator grant` does: drafted, signed, submitted.
fn authorize_here(api: &dyn StatusApi, who: &Identity, listed: &[&keys::bls::SecretKey], auth_version: u64) {
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: who.wallet.to_string(),
            auth_version: None,
            keys: listed.iter().map(|k| (h32(&kid(k)), 1)).collect(),
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("a draft")
    };
    let sig = keys::eip712::sign(&who.secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { .. } = api
        .control(ControlCommand::SubmitGrant {
            account: who.wallet.to_string(),
            auth_version,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!("a grant")
    };
}

/// A computer whose keys serve two accounts on purpose, each authorized
/// from its own wallet through this computer: the status names the one it
/// was set up for (0.31.7, the family pack: the account kept, not the one
/// authorized here last), and the other account's key is that account's.
/// Neither account's wallets are taken for ones that left, neither key is
/// one to retire, and neither key counts for an account this computer
/// doesn't know; not after a day more either.
#[test]
fn keys_of_two_accounts_on_one_computer_are_each_their_accounts() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let second = Identity::new("the holder's second account", 1_000);
    ids.push(second.clone());
    let key_b = bls("node 3's key for the second account");
    specs[3].keys.push(key_b.clone());
    let mut sim = Sim::new("two-accounts-one-computer", specs, ids.clone(), grants_for(&net, &ids[..3], &keys[..3]));
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    authorize_here(api.as_ref(), &ids[3], &[&keys[3]], 1);
    sim.run_until(boundary(D0) + 5 * 3600, 600);
    authorize_here(api.as_ref(), &second, &[&key_b], 1);
    for day in [D0 + 1, D0 + 2] {
        sim.run_until(boundary(day) + 4 * 3600, 600);
        let st = api.status();
        let a = st.account.as_ref().expect("an account");
        assert_eq!(a.address, ids[3].wallet.to_string(), "the account it was set up for, day {day}");
        let first = st.accounts.first().map(|x| x.address.clone());
        assert_eq!(first, Some(a.address.clone()), "the accounts list starts with it, day {day}");
        assert!(a.departed.is_empty(), "day {day}: {a:?}");
        for (k, wallet) in [(&keys[3], &ids[3].wallet), (&key_b, &second.wallet)] {
            let v = key(&st, &h32(&kid(k))).expect("the key");
            assert_eq!(v.standing, STANDING_AUTHORIZED, "day {day}: {v:?}");
            assert_eq!(v.granted_for.as_deref(), Some(wallet.to_string().as_str()), "day {day}: {v:?}");
            assert!(v.departed_wallets.is_empty() && !v.departed_only && !v.unlisted, "day {day}: {v:?}");
            assert!(v.unknown_account.is_none(), "day {day}: {v:?}");
        }
        assert!(
            api.alerts().iter().all(|a| !["NO_TDH", "NOT_COUNTED"].contains(&a.code.as_str())),
            "day {day}: {:?}",
            api.alerts()
        );
    }
}

/// The account {main, hot}: hot signed the newest grant listing this
/// computer's key, then left and holds TDH of its own; main's older grant
/// lists the key too. This computer's account is the one the protocol
/// counts its key for (rc.26, the smaller rule): the account shown, its
/// authorization (what Stop, Replace and Edit build on) and the key's own
/// word agree, before and after a restart, and the key that counts is
/// never one to retire.
#[test]
fn the_account_shown_is_the_one_the_key_counts_for() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut hot = Identity::new("the holder's hot wallet, then its own account", 300);
    ids[3].joined = vec![(0, hot.wallet)];
    ids[3].left = vec![(D0 + 2, hot.wallet)];
    hot.from = D0 + 2;
    ids.push(hot.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 2), &[(&keys[3], 1)]));
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet-newest-grant", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    let id = h32(&kid(&keys[3]));
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert!(api.status().account.as_ref().is_some_and(|a| a.departed.is_empty()));
    // D0 + 3 is the first day weighed with the split (D0 + 2's TDH).
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    // Two accounts' authorizations list the key now: it counts for neither,
    // so the account shown is the one kept, the one it counted for last.
    let check = |sim: &Sim, when: &str, counted: bool| {
        let st = sim.node(3).status_api().status();
        let k = key(&st, &id).expect("the key");
        let a = st.account.as_ref().expect("an account");
        if let Some(counts_for) = k.granted_for.clone().filter(|_| counted) {
            assert_eq!(a.address, counts_for, "{when}: {a:?} {k:?}");
            assert!(k.counted_lately, "{when}: {k:?}");
        }
        let g = a.account_grant.as_ref().expect("the account's authorization");
        assert_eq!(g.account, a.address, "{when}: what Stop and Replace build on: {g:?}");
        assert!(a.wallets.contains(&a.address) && !a.departed.contains(&a.address), "{when}: {a:?}");
        assert!(!k.departed_only && !k.unlisted, "{when}: the account's authorization lists it: {k:?}");
        a.address.clone()
    };
    let before = check(&sim, "the split's first day", true);
    // A restart in the next day's first minutes: the lists come back later
    // than the first pass, and the account shown stays.
    sim.run_until(boundary(D0 + 4) + 60, 600);
    sim.kill(3);
    sim.start(3);
    sim.run_until(boundary(D0 + 4) + 600, 300);
    assert_eq!(check(&sim, "just after a restart", false), before);
    sim.run_until(boundary(D0 + 4) + 4 * 3600, 600);
    assert_eq!(check(&sim, "hours after a restart", true), before);
}

/// The account {main, hot}: only hot ever authorized this computer's key,
/// through this computer. Hot leaves and holds TDH of its own, so the key
/// counts for hot's account, and that is this computer's account (rc.26,
/// the smaller rule): from the day's first minute, across a restart, the
/// key is no key to retire, no wallet that left lists it, and its account
/// is one authorized through this computer, so nothing warns of an unknown
/// account.
#[test]
fn the_only_account_of_a_key_counting_today_is_never_said_to_have_left() {
    only_account(0);
}

/// The same with this node's Ethereum source three hours late every day
/// (fourth judge): before the day's list is resolved, the newest resolved
/// list says the key counts, so nothing changes at the day's start.
#[test]
fn the_only_account_of_a_key_holds_while_the_days_list_waits_for_its_source() {
    only_account(3 * 3600);
}

fn only_account(late: u64) {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    specs[3].finality_delay = late;
    let net = devnet();
    let mut hot = Identity::new("the only signer, then its own account", 300);
    ids[3].joined = vec![(0, hot.wallet)];
    ids[3].left = vec![(D0 + 2, hot.wallet)];
    hot.from = D0 + 2;
    ids.push(hot.clone());
    let mut sim = Sim::new("departed-wallet-only-signer", specs, ids.clone(), grants_for(&net, &ids[..3], &keys[..3]));
    let api = sim.node(3).status_api();
    let id = h32(&kid(&keys[3]));
    sim.run_until(boundary(D0) + late + 4 * 3600, 600);
    authorize_here(api.as_ref(), &hot, &[&keys[3]], 1);
    sim.run_until(boundary(D0 + 1) + late + 4 * 3600, 600);
    let st = api.status();
    assert_eq!(key(&st, &id).map(|k| k.standing.clone()), Some(STANDING_AUTHORIZED.to_string()));
    let hot_w = hot.wallet.to_string();
    let check = |sim: &Sim, when: &str| {
        let st = sim.node(3).status_api().status();
        let a = st.account.as_ref().expect("an account");
        assert_eq!(a.address, hot_w, "{when}: the account the key counts for: {a:?}");
        // Main's part, which a grant watch still follows, is an account of
        // its own, never a wallet that left (sixth judge).
        assert!(a.departed.is_empty(), "{when}: {a:?}");
        let k = key(&st, &id).expect("the key");
        assert!(k.departed_wallets.is_empty() && !k.departed_only && !k.unlisted, "{when}: {k:?}");
        // No Retire for a key that counts, also right after a restart,
        // before any list is resolved (seventh judge).
        assert!(k.counted_lately, "{when}: {k:?}");
        assert!(k.unknown_account.is_none(), "{when}: {k:?}");
    };
    // The day's first minute (and, with the source late, its first hours):
    // today's list isn't resolved yet.
    sim.run_until(boundary(D0 + 3) + 60 + late / 2, 600);
    check(&sim, "before today's list");
    // A restart then: the cycles come back before their lists.
    sim.kill(3);
    sim.start(3);
    check(&sim, "right after a restart");
    sim.run_until(boundary(D0 + 3) + 600 + late / 2, 300);
    check(&sim, "minutes after a restart");
    sim.run_until(boundary(D0 + 3) + late + 4 * 3600, 600);
    check(&sim, "today's list");
    let st = sim.node(3).status_api().status();
    let k = key(&st, &id).expect("the key");
    assert_eq!(k.granted_for.as_deref(), Some(hot_w.as_str()), "it counts for hot's account: {k:?}");
}

/// The 6529 chain's joiner sends only the resolve pick of each key's
/// identity on the current daily roster (P61 8.1): a wallet's grant that
/// another wallet of its identity outranks is never sent, nor, once the
/// wallet has left, its void or pooled grants listing this computer's key.
#[test]
fn a_departed_wallets_stale_or_void_grant_is_never_sent_to_the_chain() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut hot = Identity::new("a wallet that leaves, then its own account", 300);
    ids[3].joined = vec![(0, hot.wallet)];
    ids[3].left = vec![(D0 + 2, hot.wallet)];
    hot.from = D0 + 2;
    ids.push(hot.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 2), &[(&keys[3], 1)]));
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet-joiner", specs, ids.clone(), grants);
    let sent = |sim: &Sim| -> Vec<(String, u64)> {
        (sim.node(3).chain_join_grants())().iter().map(|g| (g.account.to_string(), g.auth_version)).collect()
    };
    let main = (ids[3].wallet.to_string(), 1);
    // In the account: the main wallet's later grant is the pick; hot's is
    // stale and stays here.
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert_eq!(sent(&sim), vec![main.clone()]);
    // Hot signs two different #2s listing the key: void.
    let extra = bls("another key");
    let a = grant(&net, &hot, 2, cutoff_number(D0 + 1), &[(&keys[3], 1)]);
    let b = grant(&net, &hot, 2, cutoff_number(D0 + 1), &[(&keys[3], 1), (&extra, 1)]);
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    for i in 0..4 {
        sim.node(i).import_grant(&a).unwrap();
        sim.node(i).import_grant(&b).unwrap();
    }
    // Hot has left and holds TDH of its own: its void #2 makes its account
    // pick nothing, and the key goes on under the main wallet's grant.
    for day in [D0 + 3, D0 + 4] {
        sim.run_until(boundary(day) + 4 * 3600, 600);
        assert_eq!(sent(&sim), vec![main.clone()], "day {day}");
        // Hot's part, which a grant watch still follows, is an account of
        // its own, never a wallet that left (sixth judge).
        let a = sim.node(3).status_api().status().account.expect("an account");
        assert!(a.departed.is_empty(), "day {day}: {a:?}");
    }
}

/// The account {main, hot} of the newest-grant case: the account shown,
/// the one the key counts for, and the wallets the watch saw leave are the
/// same after a restart, and on a node that kept no account, as one
/// upgraded from rc.25 does; that account's wallets then count as ones
/// this computer authorizes for.
#[test]
fn the_account_kept_and_the_wallets_that_left_hold_over_a_restart_and_an_upgrade() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut hot = Identity::new("the hot wallet, its own account from the split", 300);
    ids[3].joined = vec![(0, hot.wallet)];
    ids[3].left = vec![(D0 + 2, hot.wallet)];
    hot.from = D0 + 2;
    ids.push(hot.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 2), &[(&keys[3], 1)]));
    grants.push(grant(&net, &hot, 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet-restart", specs, ids.clone(), grants);
    let id = h32(&kid(&keys[3]));
    let said = |sim: &Sim| {
        let st = sim.node(3).status_api().status();
        let a = st.account.clone().expect("an account");
        // Where the key counts, its account; it counts for neither while
        // both accounts' authorizations list it, and the one kept stays.
        if let Some(counts_for) = key(&st, &id).and_then(|k| k.granted_for.clone()) {
            assert_eq!(a.address, counts_for, "the account the key counts for: {a:?}");
        }
        (a.address, a.departed)
    };
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    let want = said(&sim);
    // A restart: the same.
    sim.kill(3);
    sim.start(3);
    sim.run_until(boundary(D0 + 3) + 5 * 3600, 600);
    assert_eq!(said(&sim), want, "after a restart");
    // An upgrade from rc.25: neither the account kept nor the wallets that
    // left are on disk; the account's watch is.
    sim.kill(3);
    let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    let mut settings: serde_json::Value =
        serde_json::from_slice(&store.book(BookKind::Settings).unwrap().expect("settings")).unwrap();
    let book = settings.as_object_mut().unwrap();
    assert!(book.remove("own_wallets").is_some(), "{settings}");
    book.remove("left_wallets");
    // rc.25 kept no wallet it authorized for (its join codes, a grant
    // submitted elsewhere).
    book.remove("authorizing");
    assert!(settings["grant_watches"].as_array().is_some_and(|w| !w.is_empty()), "the watch is kept");
    store.put_book(BookKind::Settings, &serde_json::to_vec(&settings).unwrap()).unwrap();
    drop(store);
    sim.start(3);
    sim.run_until(boundary(D0 + 3) + 6 * 3600, 600);
    assert_eq!(said(&sim), want, "after an upgrade");
    // The account first kept counts as one this computer authorizes for,
    // so the key counting for it raises no unknown-account warning after
    // the upgrade (fourth judge).
    let st = sim.node(3).status_api().status();
    assert!(key(&st, &id).is_some_and(|k| k.unknown_account.is_none()), "{:?}", st.keys);
    sim.kill(3);
    let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    let settings: serde_json::Value =
        serde_json::from_slice(&store.book(BookKind::Settings).unwrap().expect("settings")).unwrap();
    assert!(settings["authorizing"].get(&want.0).is_some(), "{}", settings["authorizing"]);
}

/// The split of the account {main, second}: the key counts for main's
/// account, so that is this computer's. The holder then authorizes the key
/// from second, through this computer: once that counts, the account shown
/// is the one the key counts for, and second is a wallet this computer
/// knows.
#[test]
fn a_fresh_authorization_here_counts_where_the_protocol_says() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut second = Identity::new("the holder's second wallet, then its own account", 300);
    ids[3].joined = vec![(0, second.wallet)];
    ids[3].left = vec![(D0 + 2, second.wallet)];
    second.from = D0 + 2;
    ids.push(second.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet-taken-back", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    let main_w = ids[3].wallet.to_string();
    let id = h32(&kid(&keys[3]));
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    let a = api.status().account.expect("an account");
    assert_eq!(a.address, main_w, "the key counts for main's account: {a:?}");
    authorize_here(api.as_ref(), &second, &[&keys[3]], 1);
    // Once the new authorization counts, the account shown is the one the
    // key counts for, and the wallet authorized here is one this computer
    // knows.
    sim.run_until(boundary(D0 + 4) + 4 * 3600, 600);
    let st = api.status();
    let a = st.account.as_ref().expect("an account");
    let k = key(&st, &id).expect("the key");
    // Both accounts' authorizations list the key: where it counts, the
    // account shown is that one; else the one kept.
    if let Some(counts_for) = &k.granted_for {
        assert_eq!(&a.address, counts_for, "{a:?} {k:?}");
    }
    assert_eq!(a.account_grant.as_ref().map(|g| g.account.clone()), Some(a.address.clone()), "{a:?}");
    assert!(!a.departed.contains(&a.address), "{a:?}");
    assert!(k.unknown_account.is_none(), "{k:?}");
}

/// The account's only wallet signs two different grants of one number,
/// both listing this computer's key: void, so its authorization counts for
/// nothing. The key is still listed (signing again is the step): it is no
/// key to retire, and the note about it stays.
#[test]
fn a_void_authorization_listing_the_key_keeps_it_listed() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet-void", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    let id = h32(&kid(&keys[3]));
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let extra = bls("another computer's key");
    let a = grant(&net, &ids[3], 2, cutoff_number(D0), &[(&keys[3], 1)]);
    let b = grant(&net, &ids[3], 2, cutoff_number(D0), &[(&keys[3], 1), (&extra, 1)]);
    for i in 0..4 {
        sim.node(i).import_grant(&a).unwrap();
        sim.node(i).import_grant(&b).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let st = api.status();
    let k = key(&st, &id).expect("the key");
    assert!(k.granted_for.is_none(), "a void authorization counts for nothing: {k:?}");
    assert!(!k.unlisted && !k.departed_only, "{k:?}");
}

/// The holder moves this computer's key from the account {main} to another
/// of theirs: the other account's grant lists it, and main's newest grant
/// lists it no more. That account is this computer's from then on, and
/// main is no wallet that left.
#[test]
fn a_key_moved_to_another_account_moves_the_account() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let other = Identity::new("the holder's other account", 1_000);
    ids.push(other.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.push(grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let mut sim = Sim::new("departed-wallet-move", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert_eq!(api.status().account.map(|a| a.address), Some(ids[3].wallet.to_string()));
    // Signed elsewhere, so no authorization here marks either account.
    let moved = grant(&net, &other, 1, cutoff_number(D0), &[(&keys[3], 1)]);
    let stop = grant(&net, &ids[3], 2, cutoff_number(D0), &[]);
    for i in 0..4 {
        sim.node(i).import_grant(&moved).unwrap();
        sim.node(i).import_grant(&stop).unwrap();
    }
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let a = api.status().account.expect("an account");
    assert_eq!(a.address, other.wallet.to_string(), "{a:?}");
    assert!(a.departed.is_empty(), "{a:?}");
}

/// A rotation (fourth judge): the account {main, old} becomes {main, new}
/// and {old} in one TDH day, new a wallet in no account before. The key
/// counts for main's account, so that is this computer's (the smaller
/// rule), with its new wallet; old's part, which a grant watch still
/// follows, is an account of its own.
#[test]
fn a_rotation_keeps_the_account_with_the_new_wallet() {
    rotation(false, false);
}

/// The same where the new wallet held TDH of its own before it joined
/// (fifth judge): it was in another account on the weights before.
#[test]
fn a_rotation_to_a_wallet_that_held_tdh_keeps_the_account() {
    rotation(true, false);
}

/// The same where the old wallet signed the key's authorization (sixth
/// judge): the key counts for the old wallet's account, which is shown,
/// and main's part, still watched, is no wallet that left.
#[test]
fn a_rotation_where_the_old_wallet_signed_shows_its_account() {
    rotation(false, true);
}

fn rotation(new_held_tdh: bool, old_signed: bool) {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut old = Identity::new("the holder's old wallet, then its own account", 300);
    let new = if new_held_tdh {
        // Its own account until it joins the holder's.
        let mut n = Identity::new("the holder's new wallet, its own account before", 500);
        n.left = vec![(D0 + 2, n.wallet)];
        ids.push(n.clone());
        n.wallet
    } else {
        Identity::new("the holder's new wallet, in no account before", 0).wallet
    };
    ids[3].joined = vec![(0, old.wallet), (D0 + 2, new)];
    ids[3].left = vec![(D0 + 2, old.wallet)];
    old.from = D0 + 2;
    ids.push(old.clone());
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    // The key's authorization: main's, or the old wallet's, signed while it
    // was in the account.
    let signer = if old_signed { &old } else { &ids[3] };
    grants.push(grant(&net, signer, 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]));
    let tag = format!("departed-wallet-rotation-{new_held_tdh}-{old_signed}");
    let mut sim = Sim::new(&tag, specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    sim.run_until(boundary(D0 + 3) + 4 * 3600, 600);
    let st = api.status();
    let a = st.account.as_ref().expect("an account");
    let (main_w, new_w, old_w) = (ids[3].wallet.to_string(), new.to_string(), old.wallet.to_string());
    if old_signed {
        // The key counts for the old wallet's account: that one is shown.
        assert_eq!(a.address, old_w, "{a:?}");
    } else {
        assert_eq!(a.address, main_w, "{a:?}");
        assert!(a.wallets.contains(&new_w), "{a:?}");
    }
    // The other part is an account of its own, which a grant watch still
    // follows: no wallet left (sixth judge).
    assert!(a.departed.is_empty(), "{a:?}");
    let k = key(&st, &h32(&kid(&keys[3]))).expect("the key");
    assert!(!k.unlisted && !k.departed_only && k.departed_wallets.is_empty(), "{k:?}");
}
