//! Pinned envelope vectors for rule version 1 on `6529-validator-2`:
//! complete signed transactions, each with the verdict of the stateless
//! checks. `vectors/v1/envelope.json` is what a second implementation
//! reproduces. Signatures are deterministic (RFC 6979 and RFC 8032), so the
//! file is a pure function of this crate.
//!
//! To rewrite the file after a deliberate change:
//! `CHAIN_TX_WRITE_VECTORS=1 cargo test -p chain-tx --test v1_vectors`.

mod common;

use chain_tx::codes::Reject;
use chain_tx::envelope::{admit, verify_signature};
use chain_tx::hash::{hex, keccak256, ZERO32};
use chain_tx::ops::{self, Op};
use chain_tx::sig::Native;
use chain_tx::TxHeader;
use common::v1::*;
use serde_json::{json, Value};

/// (id, what it shows, wire bytes).
fn cases() -> Vec<(String, &'static str, Vec<u8>)> {
    let names = [
        "identity_create",
        "profile_replace",
        "handle_claim",
        "nonce_skip",
        "capability_grant",
        "capability_revoke",
        "rating_set",
        "balance_transfer",
        "policy_set",
        "recovery_start",
        "proposal_create",
        "proposal_approve",
        "shared_create",
        "policy_cancel",
        "proposal_execute",
        "payout_set",
        "pending_claim",
        "identity_keep",
        "identity_leave",
    ];
    let mut out: Vec<(String, &'static str, Vec<u8>)> =
        names.iter().zip(valid_set()).map(|(n, b)| (format!("ok-{n}"), "admitted", b)).collect();
    let t = transfer();
    let refuse = |id: &str, why: &'static str, h: TxHeader, op: &Op| (format!("refuse-{id}"), why, signed(h, op));
    out.push(refuse("fee-mode-0", "fee mode 3 only", TxHeader { fee_mode: 0, ..wallet_header() }, &t));
    out.push(refuse("key-type-3", "key types 1 and 2 only", TxHeader { key_type: 3, ..wallet_header() }, &t));
    out.push(refuse("lane-16", "lanes 0-15", TxHeader { nonce_lane: 16, ..wallet_header() }, &t));
    out.push(refuse(
        "window-over-a-day",
        "at most MAX_VALIDITY",
        TxHeader { expires_at: T0 + DAY + 1, ..wallet_header() },
        &t,
    ));
    out.push(refuse("eth-ref", "no Ethereum reference", TxHeader { eth_ref_number: 1, ..wallet_header() }, &t));
    out.push(refuse(
        "rule-version-2",
        "rule version not accepted",
        TxHeader { rule_version: 2, ..wallet_header() },
        &t,
    ));
    out.push(refuse(
        "principal-zero",
        "principal zero only for IDENTITY_CREATE and PENDING_CLAIM",
        TxHeader { principal: ZERO32, ..wallet_header() },
        &t,
    ));
    let send6529 =
        Op::BalanceTransfer(ops::BalanceTransfer { asset_id: chain_tx::ids::asset_6529(), ..unwrap_transfer() });
    out.push(refuse("asset-6529", "only $fake6529 moves", wallet_header(), &send6529));
    let self_rating = Op::RatingSet(ops::RatingSet { target: keccak256(b"rc15 principal"), ..unwrap_rating() });
    out.push(refuse("self-rating", "no rating of oneself", session_header(), &self_rating));
    let mut trailing = signed(wallet_header(), &t);
    trailing.push(0);
    out.push(("refuse-trailing-byte".into(), "nothing after the signatures", trailing));
    let mut high = signed(wallet_header(), &t);
    let n = high.len();
    // Flip s to n - s and v to the other parity: the same signature's
    // high-s form.
    let sig = high[n - 4 - 65..n - 4].to_vec();
    high[n - 4 - 65..n - 4].copy_from_slice(&high_s_form(&sig));
    out.push(("refuse-high-s".into(), "low s only", high));
    // CHAIN-SPEC 1.9-1.11: shared accounts' co-signers, wallet-only
    // operations, the new bodies.
    let [c1, _] = cosigners();
    let sh = shared_header();
    out.push((
        "ok-shared-transfer-cosigned".into(),
        "a shared account's member and a co-signer",
        cosigned(sh.clone(), &t, std::slice::from_ref(&c1)),
    ));
    out.push((
        "ok-shared-transfer-sixteen-signers".into(),
        "role 0 and fifteen co-signers",
        cosigned(sh.clone(), &t, &many_cosigners(15)),
    ));
    // CHAIN-SPEC 1.9: co-signers on the operations a policy governs, an
    // identity's PAYOUT_SET among them, and on no other.
    out.push((
        "ok-identity-payout-set-cosigned".into(),
        "an identity's policy governs its payout route",
        cosigned(wallet_header(), &Op::PayoutSet(payout_set()), std::slice::from_ref(&c1)),
    ));
    let profile = Op::ProfileReplace(ops::ProfileReplace { expected_version: 1, doc_cid: vec![] });
    out.push((
        "ok-cosigned-profile-replace".into(),
        "co-signers behind a wallet on an operation no rule governs; step 9 checks them against MONEY",
        cosigned(wallet_header(), &profile, std::slice::from_ref(&c1)),
    ));
    out.push((
        "refuse-cosigner-on-identity-keep".into(),
        "IDENTITY_KEEP carries one signature",
        cosigned(wallet_header(), &Op::IdentityKeep, std::slice::from_ref(&c1)),
    ));
    out.push((
        "refuse-cosigner-on-session-key".into(),
        "a session key signs alone",
        cosigned(session_header(), &rating(), &[c1]),
    ));
    let claim_handle = Op::HandleClaim(ops::HandleClaim { handle: "new_name".into(), expected_current: "".into() });
    out.push(refuse("session-handle-claim", "HANDLE_CLAIM is the wallet's", session_header(), &claim_handle));
    out.push(refuse("session-transfer", "BALANCE_TRANSFER is the wallet's", session_header(), &t));
    out.push(refuse(
        "session-payout-set",
        "PAYOUT_SET is the wallet's",
        session_header(),
        &Op::PayoutSet(payout_set()),
    ));
    let mut no_policy_rule = member_policy();
    no_policy_rule.nodes.retain(|n| n.class != chain_tx::shared::class::POLICY);
    out.push(refuse(
        "shared-create-without-policy-rule",
        "a POLICY rule in every policy",
        wallet_header(),
        &Op::SharedCreate(no_policy_rule),
    ));
    let cancel = Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_PROPOSAL, proposal_id: ZERO32 });
    out.push(refuse("cancel-proposal-without-id", "a proposal's id for kind 3", sh, &cancel));
    let mut short = payout_set();
    short.recipients[1].bps -= 1;
    out.push(refuse("payout-9999-bps", "shares sum to 10,000", wallet_header(), &Op::PayoutSet(short)));
    let empty = Op::PendingClaim(ops::PendingClaim { pending_ids: vec![] });
    out.push(refuse(
        "empty-pending-claim",
        "at least one pending credit",
        TxHeader { principal: ZERO32, ..wallet_header() },
        &empty,
    ));
    out
}

fn unwrap_transfer() -> ops::BalanceTransfer {
    match transfer() {
        Op::BalanceTransfer(t) => t,
        _ => unreachable!(),
    }
}

fn unwrap_rating() -> ops::RatingSet {
    match rating() {
        Op::RatingSet(r) => r,
        _ => unreachable!(),
    }
}

fn high_s_form(sig: &[u8]) -> Vec<u8> {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
        0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ];
    let mut out = sig.to_vec();
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = N[i] as i16 - sig[32 + i] as i16 - borrow;
        out[32 + i] = v.rem_euclid(256) as u8;
        borrow = (v < 0) as i16;
    }
    out[64] ^= 27 ^ 28;
    out
}

/// Steps 1 to 6, then step 8's signatures, with the session key `signers`
/// names: the checks that need no state or clock.
fn verdict(bytes: &[u8]) -> Value {
    let pk = session().public_key();
    let checked = admit(bytes, &rules()).and_then(|a| {
        let key = (a.tx.header.key_type == 2).then_some(&pk);
        verify_signature(&a, key, &Native).map(|_| a)
    });
    match checked {
        Ok(a) => json!({
            "ok": {
                "txId": hex(&a.tx_id),
                "txLeaf": hex(&a.tx.tx_leaf(&a.tx_id)),
                "opType": a.tx.op_type,
                "size": a.size,
            }
        }),
        Err(Reject { code, detail }) => json!({ "code": code, "detail": detail }),
    }
}

fn build() -> Value {
    let co_signers: Vec<Value> = (1..=15)
        .map(|i| {
            let seed = format!("rc15 co-signer {i}");
            let w = chain_tx::testing::Wallet::from_seed(seed.as_bytes());
            json!({ "seed": format!("keccak256(\"{seed}\")"), "address": hex(&w.address()) })
        })
        .collect();
    json!({
        "format": "6529-chain-tx-vectors/1",
        "about": "Signed transactions under rule version 1 on 6529-validator-2, with the verdict of the checks that need no state or clock (CHAIN-SPEC section 1.5, steps 1-6, then step 8's signatures, a session key's being the one signers names). code and detail are P40's result code and field detail.",
        "networkId": hex(&chain_tx::ids::NETWORK_ID_VALIDATOR_2),
        "ruleVersion": 1,
        "signers": {
            "wallet": { "seed": "keccak256(\"rc15 wallet\")", "address": hex(&wallet().address()) },
            "sessionKey": {
                "seed": "keccak256(\"rc15 session key\")",
                "publicKey": hex(&session().public_key()),
                "keyId": hex(&session().key_id()),
            },
            "coSigners": co_signers,
            "sharedAccount": hex(&shared_account()),
        },
        "cases": cases().into_iter().map(|(id, why, bytes)| json!({
            "id": id,
            "shows": why,
            "bytes": hex(&bytes),
            "verdict": verdict(&bytes),
        })).collect::<Vec<_>>(),
    })
}

#[test]
fn v1_envelope_vectors() {
    let path = format!("{}/vectors/v1/envelope.json", env!("CARGO_MANIFEST_DIR"));
    let mut text = serde_json::to_string_pretty(&build()).unwrap();
    text.push('\n');
    if std::env::var_os("CHAIN_TX_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let pinned = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(pinned.replace("\r\n", "\n"), text, "vectors/v1/envelope.json differs from this crate's output");
    // Every refusal refuses, every admission admits.
    let v: Value = serde_json::from_str(&pinned).unwrap();
    for c in v["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        assert_eq!(id.starts_with("ok-"), c["verdict"].get("ok").is_some(), "{id}");
    }
}
