//! The owner's move (B24): a computer whose key signs for account A makes
//! a new key, a wallet of account B authorizes it as a share next to B's
//! existing key, and the old key is retired. The old key never signs
//! again, and account A gets no vote from this computer after that. A
//! key listed by two accounts on one day counts for neither (P53 §5.3, no
//! pools), so the move uses a new key and that case cannot arise.

mod common;

use common::*;
use node_api::status::Outcome;
use node_api::status::{ControlCommand, ControlReply};
use protocol::messages::boundary;

#[test]
fn a_computer_moves_to_another_account_with_a_new_key_and_the_old_one_never_signs_again() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 3's second key, made for the move ("Keys › Replace").
    let fresh = bls("node 3, the new key");
    specs[3].keys.push(fresh.clone());
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let mut sim = Sim::new("key-move", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    let old = kid(&keys[3]);
    assert!(!sim.published_votes(&old, D0).is_empty(), "the old key signs for account 3 on D0");

    // Account 0's wallet authorizes node 0's key (kept by its keyId, as the
    // network holds it) and node 3's new key, 60% and 40%.
    let api = sim.node(3).status_api();
    let k0 = node_api::hex::h32(&kid(&keys[0]));
    let kf = node_api::hex::h32(&kid(&fresh));
    let ControlReply::Draft { digest, typed_data } = api
        .control(ControlCommand::DraftGrant {
            account: ids[0].wallet.to_string(),
            auth_version: None,
            keys: vec![(k0, 6_000), (kf.clone(), 4_000)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!("a draft")
    };
    let typed: serde_json::Value = serde_json::from_str(&typed_data).unwrap();
    assert_eq!(
        typed["message"]["authVersion"]
            .as_str()
            .map(|s| s.parse::<u64>().unwrap())
            .or(typed["message"]["authVersion"].as_u64()),
        Some(2)
    );
    let shares: Vec<String> = typed["message"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["share"].as_str().map(str::to_string).unwrap_or_else(|| k["share"].to_string()))
        .collect();
    assert_eq!(shares, vec!["6000", "4000"]);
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
    // The old key is retired here: account 3's authorization still lists
    // it, and without this the node would go on signing for account 3.
    api.control(ControlCommand::RetireKey { key_id: node_api::hex::h32(&old) }).unwrap();
    assert!(api.keys().keys.iter().all(|k| !k.key.key_id.eq_ignore_ascii_case(&node_api::hex::h32(&old))));
    // Sent again, as a page does when the first answer was lost: done
    // already, never "isn't a key of this validator".
    assert_eq!(api.control(ControlCommand::RetireKey { key_id: node_api::hex::h32(&old) }), Ok(ControlReply::Ok));
    // A retired key is never drafted again.
    assert!(api
        .control(ControlCommand::DraftGrant {
            account: ids[3].wallet.to_string(),
            auth_version: None,
            keys: vec![(node_api::hex::h32(&old), 1)],
            keep_current: None,
        })
        .is_err());

    sim.run_until(after_final(D0 + 2), 900);
    for day in [D0 + 1, D0 + 2] {
        assert!(sim.published_votes(&old, day).is_empty(), "the old key signs nothing on {day}");
        assert!(!sim.published_votes(&kid(&fresh), day).is_empty(), "the new key signs on {day}");
        assert!(!sim.published_votes(&kid(&keys[0]), day).is_empty(), "account 0's first key still signs on {day}");
        let rec = sim.record(3, day);
        assert_eq!(rec.keys.len(), 1, "node 3 reports for its new key only: {:?}", rec.keys);
        assert_eq!(rec.keys[0].outcome, Outcome::Signed);
        let cert = sim.record(0, day).certificate.expect("a certificate");
        assert_eq!(cert.signing_accounts, 3, "accounts 0, 1 and 2 sign; account 3 has no key that signs");
    }
}
