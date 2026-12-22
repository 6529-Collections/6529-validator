//! B33: two grants of one wallet with one `authVersion` void that version
//! (P53 §5.2). A second computer that drafted version 1 for a wallet whose
//! version 1 already authorized another machine would have cancelled it.
//! A draft now takes the next version after every one this node or its
//! peers hold, refuses while no peer answers, and a signed grant whose
//! version another device took meanwhile is not sent.

mod common;

use common::*;
use node_api::ports::ControlError;
use node_api::status::{ControlCommand, ControlReply};
use node_api::StatusApi;

/// The draft's `authVersion` and its keys' public keys (`0x` hex).
fn drafted(r: Result<ControlReply, ControlError>) -> (u64, Vec<String>, String) {
    let ControlReply::Draft { typed_data, digest } = r.unwrap() else { panic!("not a draft") };
    let v: serde_json::Value = serde_json::from_str(&typed_data).unwrap();
    let m = &v["message"];
    let auth = m["authVersion"].as_str().map(|s| s.parse().unwrap()).or_else(|| m["authVersion"].as_u64()).unwrap();
    let keys = m["keys"].as_array().unwrap().iter().map(|k| k["pubkey"].as_str().unwrap().to_lowercase()).collect();
    (auth, keys, digest)
}

fn draft(
    api: &dyn StatusApi,
    id: &Identity,
    auth: Option<u64>,
    keys: Vec<(String, u16)>,
    keep: bool,
) -> Result<ControlReply, ControlError> {
    api.control(ControlCommand::DraftGrant {
        account: id.wallet.to_string(),
        auth_version: auth,
        keys,
        keep_current: keep.then_some(true),
    })
}

fn submit(api: &dyn StatusApi, id: &Identity, auth: u64, digest: &str) -> Result<ControlReply, ControlError> {
    let sig = keys::eip712::sign(&id.secret, &node_api::hex::parse32(digest).unwrap()).unwrap();
    api.control(ControlCommand::SubmitGrant {
        account: id.wallet.to_string(),
        auth_version: auth,
        signature: keys::hex::encode0x(&sig),
    })
}

fn pubkey(k: &keys::bls::SecretKey) -> String {
    keys::hex::encode0x(&k.public_key().to_bytes()).to_lowercase()
}

/// Node 3 is a new computer: it holds none of the network's grants and no
/// history (so gossip gives it none). Account 0 authorized node 0's key in
/// version 1.
fn second_computer(tag: &str) -> (Sim, Vec<Identity>, Vec<keys::bls::SecretKey>) {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].no_grants = true;
    let grants = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let sim = Sim::new(tag, specs, ids.clone(), grants);
    (sim, ids, keys)
}

#[test]
fn a_second_computer_drafts_the_next_version_and_keeps_the_first_key() {
    let (sim, ids, keys) = second_computer("versions-next");
    let api = sim.node(3).status_api();
    // The account page already shows the authorization the network holds.
    let view = api.account(&ids[0].wallet.to_string()).unwrap();
    let held = view.latest_grant.expect("version 1, from a peer");
    assert_eq!(held.auth_version, 1);
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let (auth, listed, digest) = drafted(draft(api.as_ref(), &ids[0], None, vec![(k3, 1)], true));
    assert_eq!(auth, 2, "never version 1 again: that would void the first computer's");
    assert_eq!(listed, vec![pubkey(&keys[0]), pubkey(&keys[3])], "the first computer's key is kept");
    assert!(matches!(submit(api.as_ref(), &ids[0], 2, &digest), Ok(ControlReply::Grant { .. })));
    // A third computer, whose book has version 1 only, drafts version 3.
    let (auth, _, _) = drafted(draft(sim.node(1).status_api().as_ref(), &ids[0], None, vec![], false));
    assert_eq!(auth, 3);
    // Naming a version the network holds is refused.
    match draft(api.as_ref(), &ids[0], Some(2), vec![], false) {
        Err(ControlError::Refused(m)) => assert!(m.contains("is taken") && m.contains("Draft version 3"), "{m}"),
        other => panic!("{other:?}"),
    }
}

/// The same grant submitted twice: the first answer never reached the page
/// (a connection dropped, a client that stopped waiting), and the page sent
/// the signature again. The second answer says the validator kept it
/// already, with the first answer's grant, day, time and peers, and needs
/// neither the draft nor a peer: with both gone it is the same answer.
#[test]
fn a_grant_submitted_twice_answers_that_it_was_kept() {
    let (sim, ids, keys) = second_computer("versions-twice");
    let api = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let (auth, _, digest) = drafted(draft(api.as_ref(), &ids[0], None, vec![(k3, 1)], true));
    let first = submit(api.as_ref(), &ids[0], auth, &digest).unwrap();
    let ControlReply::Grant { grant_hash, effective_from_day, received_unix, already_submitted, sent_to } = first
    else {
        panic!("{first:?}")
    };
    assert!(!already_submitted);
    assert!(sent_to.is_some_and(|n| n > 0), "published to its peers: {sent_to:?}");
    assert!(received_unix.is_some());
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    std::fs::remove_file(sim.dirs[3].grant_draft(&ids[0].wallet, auth)).unwrap();
    let again = submit(api.as_ref(), &ids[0], auth, &digest).unwrap();
    assert_eq!(
        again,
        ControlReply::Grant { grant_hash, effective_from_day, received_unix, already_submitted: true, sent_to }
    );
    // Its view is unchanged: one grant, sent as before.
    let held: Vec<_> = api.keys().grants.into_iter().filter(|g| g.account == ids[0].wallet.to_string()).collect();
    assert_eq!(held.iter().filter(|g| g.auth_version == auth).count(), 1);
}

/// The first send of a grant met a settings write that failed after the
/// grant was held: the answer is the failure, and the grant stays held and
/// marked to be written. Sent again, it answers as kept, and the next pass
/// writes the grants book, so the grant outlives a restart.
#[test]
fn a_grant_whose_first_send_failed_to_save_is_written_after_all() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].no_grants = true;
    let fail: std::sync::Arc<std::sync::atomic::AtomicBool> = Default::default();
    let f = fail.clone();
    specs[3].store = Some(std::sync::Arc::new(move |inner| {
        std::sync::Arc::new(FailingStore { inner, fail: f.clone() }) as std::sync::Arc<dyn node_api::ports::Store>
    }));
    let grants = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("versions-save-failed", specs, ids.clone(), grants);
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    // Held, not a draft: an unsent draft of the same version is listed too.
    let held = |sim: &Sim, auth: u64| {
        let api = sim.node(3).status_api();
        let mine = |g: &node_api::status::GrantView| g.account == ids[0].wallet.to_string() && g.auth_version == auth;
        api.keys().grants.into_iter().filter(|g| mine(g) && g.grant_hash.is_some()).count()
    };
    let api = sim.node(3).status_api();
    let (auth, _, digest) = drafted(draft(api.as_ref(), &ids[0], None, vec![(k3, 1)], true));
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(submit(api.as_ref(), &ids[0], auth, &digest), Err(ControlError::Refused(_))));
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    let again = submit(api.as_ref(), &ids[0], auth, &digest).unwrap();
    assert!(matches!(again, ControlReply::Grant { already_submitted: true, .. }), "{again:?}");
    assert_eq!(held(&sim, auth), 1);
    // No peer gives it back after the restart: it must come from this
    // node's own books.
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    sim.step();
    sim.kill(3);
    sim.start(3);
    assert_eq!(held(&sim, auth), 1, "the grant was lost with the restart");
}

/// A gate a test closes on a node's block checks: once armed, each check
/// waits there until the test opens it.
#[derive(Default)]
struct Gate {
    /// (armed, checks waiting or passed since, open)
    state: std::sync::Mutex<(bool, usize, bool)>,
    moved: std::sync::Condvar,
}

impl Gate {
    fn pass(&self) {
        let mut g = self.state.lock().unwrap();
        if !g.0 {
            return;
        }
        g.1 += 1;
        self.moved.notify_all();
        while !g.2 {
            g = self.moved.wait(g).unwrap();
        }
    }
    fn arm(&self) {
        self.state.lock().unwrap().0 = true;
    }
    fn wait_for(&self, checks: usize) -> bool {
        let g = self.state.lock().unwrap();
        let limit = std::time::Duration::from_secs(10);
        let (g, _) = self.moved.wait_timeout_while(g, limit, |g| g.1 < checks).unwrap();
        g.1 >= checks
    }
    fn open(&self) {
        self.state.lock().unwrap().2 = true;
        self.moved.notify_all();
    }
}

/// node-ui answered 504 while a grant's submission was still at work, and
/// the page sent it again at once. The second waits for the first, never
/// checks, keeps or publishes the grant beside it, and answers as kept,
/// with the first answer's day, time and peers.
#[test]
fn a_grant_sent_again_while_the_first_runs_waits_for_it() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].no_grants = true;
    let gate = std::sync::Arc::new(Gate::default());
    let g = gate.clone();
    specs[3].on_check = Some(std::sync::Arc::new(move || g.pass()));
    let grants = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let sim = Sim::new("versions-twice-at-once", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let (auth, _, digest) = drafted(draft(api.as_ref(), &ids[0], None, vec![(k3, 1)], true));
    let mine = || sim.published(node_api::ports::TopicKind::Grants).iter().filter(|(n, _)| *n == 3).count();
    let before = mine();
    gate.arm();
    let (first, second) = std::thread::scope(|sc| {
        let first = sc.spawn(|| submit(api.as_ref(), &ids[0], auth, &digest));
        assert!(gate.wait_for(1), "the first submission reached its block check");
        let second = sc.spawn(|| submit(api.as_ref(), &ids[0], auth, &digest));
        // Time for the second to reach the first, or the block check.
        std::thread::sleep(std::time::Duration::from_millis(500));
        gate.open();
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_eq!(mine() - before, 1, "published once: {first:?} {second:?}");
    let Ok(ControlReply::Grant { grant_hash, effective_from_day, received_unix, already_submitted: false, sent_to }) =
        first
    else {
        panic!("{first:?}")
    };
    assert!(sent_to.is_some_and(|n| n > 0), "{sent_to:?}");
    assert_eq!(
        second,
        Ok(ControlReply::Grant { grant_hash, effective_from_day, received_unix, already_submitted: true, sent_to })
    );
}

/// B132, B135: a new computer joining through Tor can reach the Authorize
/// step before its light client has a final block, so before it can check
/// the block of the account's authorization and keep a copy. The account
/// page still shows that authorization as its peers serve it, so the setup
/// keeps the first computer's key, and a setup draft asked to keep the
/// account's keys keeps them, though the page had seen none.
#[test]
fn before_a_final_block_a_new_computer_still_sees_the_accounts_keys() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].no_grants = true;
    let unanchored = specs[3].unanchored.clone();
    unanchored.store(true, std::sync::atomic::Ordering::SeqCst);
    let grants = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("versions-unanchored", specs, ids.clone(), grants);
    sim.step();
    let api = sim.node(3).status_api();
    // No final block yet: the status names none, and a draft says why.
    assert_eq!(api.status().data.anchor_number, None);
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    match draft(api.as_ref(), &ids[0], None, vec![(k3.clone(), 1)], true) {
        Err(ControlError::Refused(m)) => assert!(m.contains("no confirmed block this validator can name yet"), "{m}"),
        other => panic!("{other:?}"),
    }
    // Version 1 as the peers serve it, with the first computer's key,
    // though this computer can't check its block and so keeps no copy.
    let view = api.account(&ids[0].wallet.to_string()).unwrap();
    let served = view.latest_grant.expect("version 1, as the peers serve it");
    assert_eq!(served.auth_version, 1);
    assert_eq!(served.pubkeys, vec![pubkey(&keys[0])]);
    assert_eq!(served.keys, vec![(node_api::hex::h32(&kid(&keys[0])), served.keys[0].1)]);
    // With a final block, the draft keeps the first computer's key.
    unanchored.store(false, std::sync::atomic::Ordering::SeqCst);
    sim.step();
    let api = sim.node(3).status_api();
    assert!(api.status().data.anchor_number.is_some());
    let (auth, listed, _) = drafted(draft(api.as_ref(), &ids[0], None, vec![(k3.clone(), 1)], true));
    assert_eq!(auth, 2, "never version 1 again");
    assert_eq!(listed, vec![pubkey(&keys[0]), pubkey(&keys[3])], "the first computer's key stays");
    // For an account with no authorization yet, keeping its keys keeps none.
    let (auth, listed, _) = drafted(draft(api.as_ref(), &ids[3], None, vec![(k3, 1)], true));
    assert_eq!((auth, listed), (1, vec![pubkey(&keys[3])]));
}

/// A file at the next number that can't be read may be the only copy of a
/// signed authorization (imported while no validator ran), and so may a
/// signed file not sent yet. A draft never writes over either: one this
/// node numbers takes the first number after them, and one that names
/// such a number is refused. Each file is left as it is.
#[test]
fn a_draft_never_writes_over_a_file_it_cant_read_or_a_signed_one() {
    let (sim, ids, keys) = second_computer("versions-kept-files");
    let api = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    std::fs::create_dir_all(sim.dirs[3].grants()).unwrap();
    // Version 2's file, cut short.
    let two = sim.dirs[3].grant_draft(&ids[0].wallet, 2);
    let cut = br#"{"account": "0x"#.to_vec();
    std::fs::write(&two, &cut).unwrap();
    // Version 3's, signed and not sent yet.
    let three = sim.dirs[3].grant_draft(&ids[0].wallet, 3);
    let hash = format!("0x{}", "dd".repeat(32));
    let file = node::api::GrantDraft {
        account: ids[0].wallet.to_string(),
        auth_version: 3,
        ref_block_number: 1,
        ref_block_hash: format!("0x{}", "ee".repeat(32)),
        keys: vec![],
        typed_data: "{}".into(),
        digest: hash.clone(),
        submitted: Some(hash),
    };
    let signed = serde_json::to_vec_pretty(&file).unwrap();
    std::fs::write(&three, &signed).unwrap();
    // Numbered here: past both.
    let (auth, _, _) = drafted(draft(api.as_ref(), &ids[0], None, vec![(k3.clone(), 1)], true));
    assert_eq!(auth, 4);
    assert!(sim.dirs[3].grant_draft(&ids[0].wallet, 4).exists());
    // Named: refused, by file.
    match draft(api.as_ref(), &ids[0], Some(2), vec![(k3.clone(), 1)], true) {
        Err(ControlError::Refused(m)) => {
            assert!(m.contains(&two.display().to_string()) && m.contains("can't be read"), "{m}");
            assert!(m.contains("nothing was drafted") && m.contains("leave the version out"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    match draft(api.as_ref(), &ids[0], Some(3), vec![(k3, 1)], true) {
        Err(ControlError::Refused(m)) => {
            assert!(m.contains(&three.display().to_string()) && m.contains("holds a signed authorization"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read(&two).unwrap(), cut, "the file is as it was");
    assert_eq!(std::fs::read(&three).unwrap(), signed, "the file is as it was");
}

/// A draft this node numbers moves past at most 100 kept files. At the
/// next one it is refused, and as the version was left out already, the
/// refusal names the first version past them instead of saying to leave
/// it out.
#[test]
fn a_draft_past_the_most_kept_files_names_the_next_version() {
    let (sim, ids, _) = second_computer("versions-kept-most");
    let api = sim.node(3).status_api();
    std::fs::create_dir_all(sim.dirs[3].grants()).unwrap();
    // Versions 2 to 102, each cut short: the 100 a draft moves past, and
    // the one it stops at.
    let cut = br#"{"account": "0x"#;
    for v in 2..=102 {
        std::fs::write(sim.dirs[3].grant_draft(&ids[0].wallet, v), cut).unwrap();
    }
    let last = sim.dirs[3].grant_draft(&ids[0].wallet, 102);
    match draft(api.as_ref(), &ids[0], None, vec![], false) {
        Err(ControlError::Refused(m)) => {
            assert!(m.contains(&last.display().to_string()), "{m}");
            assert!(m.contains("Draft version 103 or higher"), "{m}");
            assert!(!m.contains("leave the version out"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!sim.dirs[3].grant_draft(&ids[0].wallet, 103).exists(), "nothing drafted");
}

/// `validator grant draft`'s signed file with its `state` taken out by
/// hand still holds the wallet's signature, so this node takes it for
/// signed too. It is never listed as a draft waiting for a signature, and
/// never removed as abandoned when another grant is submitted, even at a
/// version the account holds by then. Nor is one that still says
/// `SUBMITTED` but lost its signature, the reverse hand edit.
#[test]
fn a_signed_file_without_its_state_is_never_listed_or_removed_as_a_draft() {
    let (sim, ids, keys) = second_computer("versions-signed-kept");
    let api = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    std::fs::create_dir_all(sim.dirs[3].grants()).unwrap();
    // That file at version 1, which the account holds once version 2 is
    // submitted below, and at version 3, past it. At version 4, the same
    // file with `state` SUBMITTED and no signature.
    let hash = format!("0x{}", "dd".repeat(32));
    let file = |v: u64, key: &str, value: &str| {
        let mut text = serde_json::json!({
            "format": 1,
            "account": ids[0].wallet.to_string(),
            "auth_version": v,
            "ref_block_number": 1,
            "ref_block_hash": format!("0x{}", "ee".repeat(32)),
            "keys": [],
            "typed_data": {},
            "digest": hash,
            "grant_hash": hash,
            "published": false,
            "created_unix": 1,
        });
        text[key] = value.into();
        let path = sim.dirs[3].grant_draft(&ids[0].wallet, v);
        let bytes = serde_json::to_vec_pretty(&text).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        (path, bytes)
    };
    let signature = format!("0x{}", "11".repeat(65));
    let (held, held_bytes) = file(1, "signature", signature.as_str());
    let (past, past_bytes) = file(3, "signature", signature.as_str());
    let (stated, stated_bytes) = file(4, "state", "SUBMITTED");
    let (auth, _, digest) = drafted(draft(api.as_ref(), &ids[0], None, vec![(k3, 1)], true));
    assert_eq!(auth, 2);
    assert!(matches!(submit(api.as_ref(), &ids[0], 2, &digest), Ok(ControlReply::Grant { .. })));
    assert_eq!(std::fs::read(&held).unwrap(), held_bytes, "the file is as it was");
    assert_eq!(std::fs::read(&past).unwrap(), past_bytes, "the file is as it was");
    assert_eq!(std::fs::read(&stated).unwrap(), stated_bytes, "the file is as it was");
    let listed: Vec<_> = api.keys().grants.into_iter().filter(|g| g.state == "DRAFT").collect();
    assert!(listed.is_empty(), "{listed:?}");
}

#[test]
fn with_no_peer_a_draft_is_refused_unless_the_version_is_named() {
    let (sim, ids, keys) = second_computer("versions-blind");
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    let api = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    match draft(api.as_ref(), &ids[0], None, vec![(k3.clone(), 1)], false) {
        Err(ControlError::Refused(m)) => {
            assert!(m.contains("Can't see this account's existing authorizations yet"), "{m}");
            assert!(m.contains("--auth-version"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    // The operator's override.
    let (auth, _, _) = drafted(draft(api.as_ref(), &ids[0], Some(5), vec![(k3, 1)], false));
    assert_eq!(auth, 5);
}

#[test]
fn a_version_another_device_took_meanwhile_is_not_sent() {
    let (sim, ids, keys) = second_computer("versions-race");
    let here = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let (auth, _, digest) = drafted(draft(here.as_ref(), &ids[0], None, vec![(k3, 1)], true));
    assert_eq!(auth, 2);
    // Meanwhile another device drafts and signs version 2 too.
    let there = sim.node(1).status_api();
    let k1 = node_api::hex::h32(&kid(&keys[1]));
    let (other, _, other_digest) = drafted(draft(there.as_ref(), &ids[0], None, vec![(k1, 1)], false));
    assert_eq!(other, 2, "unsigned drafts are private: both took 2");
    assert!(submit(there.as_ref(), &ids[0], 2, &other_digest).is_ok());
    let published = sim.published(node_api::ports::TopicKind::Grants).len();
    match submit(here.as_ref(), &ids[0], 2, &digest) {
        Err(ControlError::Refused(m)) => {
            assert!(m.contains("was signed elsewhere") && m.contains("takes version 3"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sim.published(node_api::ports::TopicKind::Grants).len(), published, "nothing sent");
    // Drafted again, it takes version 3.
    let (again, _, _) = drafted(draft(here.as_ref(), &ids[0], None, vec![], false));
    assert_eq!(again, 3);
}

/// A version that two different grants of the wallet carry counts
/// for neither (P53 §5.2), and the keys view says so: VOIDED, where it read
/// as in force or waiting.
#[test]
fn a_version_two_grants_carry_reads_voided() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("grant-voided", specs, ids.clone(), grants_for(&net, &ids, &keys));
    let a = grant(&net, &ids[0], 2, cutoff_number(D0 - 1), &[(&keys[0], 1)]);
    let b = grant(&net, &ids[0], 2, cutoff_number(D0 - 1), &[(&keys[0], 2)]);
    sim.node(0).import_grant(&a).unwrap();
    sim.node(0).import_grant(&b).unwrap();
    sim.run_until(protocol::messages::boundary(D0) + 600, 300);
    let views = sim.node(0).status_api().keys().grants;
    let states: Vec<(u64, String)> = views.iter().map(|g| (g.auth_version, g.state.clone())).collect();
    assert_eq!(states.iter().filter(|(v, s)| *v == 2 && s == "VOIDED").count(), 2, "{states:?}");
    assert!(states.iter().any(|(v, s)| *v == 1 && s == "SUPERSEDED"), "{states:?}");
}

/// A wallet's late signature of a draft the holder replaced is refused,
/// not sent: two grants of one version would void it (P53 §5.2; the page's
/// side of B33 is that a signature after Cancel is never submitted).
#[test]
fn a_late_signature_of_a_replaced_draft_is_refused() {
    let (sim, ids, keys) = second_computer("versions-late-signature");
    let here = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let (auth, _, first) = drafted(draft(here.as_ref(), &ids[0], None, vec![(k3.clone(), 1)], true));
    // Cancelled, and drafted again: the same version, another share.
    let (again, _, second) = drafted(draft(here.as_ref(), &ids[0], Some(auth), vec![(k3, 2)], true));
    assert_eq!(again, auth);
    assert_ne!(first, second);
    assert!(submit(here.as_ref(), &ids[0], auth, &second).is_ok());
    let published = sim.published(node_api::ports::TopicKind::Grants).len();
    // The wallet's signature of the first draft comes late.
    match submit(here.as_ref(), &ids[0], auth, &first) {
        Err(ControlError::Refused(_) | ControlError::Invalid(_)) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(sim.published(node_api::ports::TopicKind::Grants).len(), published, "nothing sent");
    let views = here.keys().grants;
    assert!(views.iter().all(|g| g.state != "VOIDED"), "{views:?}");
}

/// An account's grant that counts at `authVersion` 2^64 - 1, the highest a
/// uint64 holds, which P53 allows: no later version exists. A draft is
/// refused with a plain answer, never wrapped to version 0 and never a
/// panic, with the version left out or named. So is the signature of an
/// earlier draft, which the grant at the top went past.
#[test]
fn past_the_highest_version_a_draft_is_refused_not_wrapped() {
    let (sim, ids, keys) = second_computer("versions-top");
    let here = sim.node(3).status_api();
    let (auth, _, digest) = drafted(draft(here.as_ref(), &ids[0], None, vec![], false));
    assert_eq!(auth, 2);
    let top = grant(&devnet(), &ids[0], u64::MAX, cutoff_number(D0 - 1), &[(&keys[0], 1)]);
    assert!(sim.node(3).import_grant(&top).unwrap());
    for named in [None, Some(7), Some(u64::MAX)] {
        match draft(here.as_ref(), &ids[0], named, vec![], false) {
            Err(ControlError::Refused(m)) => assert!(m.contains("the highest number"), "{m}"),
            other => panic!("{named:?}: {other:?}"),
        }
    }
    match submit(here.as_ref(), &ids[0], auth, &digest) {
        Err(ControlError::Refused(m)) => {
            assert!(m.contains("was signed elsewhere") && m.contains("the highest number"), "{m}");
        }
        other => panic!("{other:?}"),
    }
}
