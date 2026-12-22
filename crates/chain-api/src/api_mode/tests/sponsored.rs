//! Sponsored drafts (P61 "Fee sponsors: rule version 11"): `feeMode` 1 and
//! 2 on `/v1/draft`, step 9's sponsor checks run before anything is signed,
//! and a mode-2 submit carrying the sponsor's signature, under sponsorship
//! opened over row 7 (`chain_tx::sponsor::opened`, as the sponsors' own
//! tests run it); and describe's answer for a mode-2 sponsor with rules
//! (P61 1.34), over row 7 and over the wallet rules'
//! row.

use chain_exec::money;
use chain_exec::typed::SponsorAllowance;
use chain_exec::wallet::WalletRecord;
use chain_state::keys::HolderKind;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sponsor::{flags, member};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::WalletPolicy;
use chain_tx::wave_ops::Member;

use super::*;

const E: u128 = 1_000_000_000_000_000_000;
const ALLOWANCE: B32 = [0x77; 32];
const SPONSOR: [u8; 20] = [0x5b; 20];

fn signer() -> Wallet {
    Wallet::from_seed(b"api mode sponsored signer")
}

fn sponsor_wallet() -> Wallet {
    Wallet::from_seed(b"api mode mode-2 sponsor")
}

/// The views of `s` with sponsorship open, both modes, over row 7; with
/// `open` false, row 7 alone.
fn views(s: &State, open: bool) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let r7 = r.clone().into_row7_preview();
        if open {
            chain_tx::sponsor::opened(r7, true)
        } else {
            r7
        }
    });
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// The views of `s` over row 7 with `f` applied to each rule set.
fn views_with(s: &State, f: impl Fn(Rules) -> Rules) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| f(r.clone().into_row7_preview()));
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

/// An allowance at `id` for the signer's wallet, for BALANCE_TRANSFER,
/// holding 100, with `flags` and a per-action cap of `per_action`.
fn allowance(s: &mut State, id: &B32, ops: &[u16], flags: u8, per_action: u128) {
    let al = SponsorAllowance {
        sponsor: SPONSOR,
        asset_id: cur(),
        beneficiaries: vec![Member { kind: member::ADDRESS, value: address_word(&signer().address()) }],
        ops: ops.to_vec(),
        per_action_cap: per_action,
        per_beneficiary_cap: 0,
        total_cap: 100 * E,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: E,
        flags,
        expires_at: T0 + 30 * 86_400_000,
    };
    typed::put(s, &keys::sponsor_allowance(id), &al).unwrap();
    money::credit(s, HolderKind::Escrow, id, &cur(), 100 * E).unwrap();
}

fn hub_on(name: &str, views: Views) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views);
    hub
}

/// The signer's transfer of 1 to another wallet, paid as `fee` says.
fn transfer(fee: J) -> J {
    let mut j = json!({
        "opType": "BALANCE_TRANSFER",
        "signer": h(&signer().address()),
        "body": {
            "assetId": h32(&cur()), "amount": E.to_string(), "recipientKind": 2,
            "recipient": h32(&address_word(&[0x0b; 20])), "memo": h32(&ZERO32),
        },
    });
    for (k, v) in fee.as_object().unwrap() {
        j[k] = v.clone();
    }
    j
}

/// The refusal's status and message.
fn refused(hub: &Hub, req: &J) -> (u16, String) {
    let r = post(hub, "/v1/draft", req);
    (r.status, r.json()["error"]["message"].as_str().unwrap_or("").to_string())
}

#[test]
fn a_mode_1_draft_names_the_allowance_that_pays() {
    let mut s = state();
    allowance(&mut s, &ALLOWANCE, &[chain_tx::ops::code::BALANCE_TRANSFER], flags::COVERS_FAILURES, 10 * E);
    let hub = hub_on("sponsor-mode1", views(&s, true));
    let r = post(&hub, "/v1/draft", &transfer(json!({ "feeMode": 1, "sponsorRef": h32(&ALLOWANCE) })));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let hd = &d["envelope"]["header"];
    assert_eq!((&hd["feeMode"], &hd["sponsorRef"], &hd["nonce"]), (&json!(1), &json!(h32(&ALLOWANCE)), &json!("0")));
    assert_eq!(d["signatures"].as_array().unwrap().len(), 1, "the signer alone");
    assert_eq!(
        d["feePayer"],
        json!({ "kind": "sponsor", "mode": 1, "account": h(&SPONSOR), "allowanceId": h32(&ALLOWANCE),
                "paysFailure": true, "failurePayer": null })
    );
    assert_eq!(d["sponsorApproval"], J::Null);
    // Its maxFee covers the worst, as a mode-3 draft's does.
    let worst: u128 = d["fee"]["worst"].as_str().unwrap().parse().unwrap();
    let max_fee: u128 = hd["maxFee"].as_str().unwrap().parse().unwrap();
    assert!(max_fee >= worst && worst > 0);
    // The txId covers the sponsor: the same draft in mode 3 has another.
    let mine = post(&hub, "/v1/draft", &transfer(json!({})));
    assert_eq!(mine.status, 200, "{}", String::from_utf8_lossy(&mine.body));
    assert_ne!(mine.json()["data"]["txId"], d["txId"]);
    assert_eq!(mine.json()["data"]["envelope"]["header"]["feeMode"], json!(3));
}

#[test]
fn a_mode_1_draft_is_refused_as_step_9_would_refuse_it() {
    let bt = chain_tx::ops::code::BALANCE_TRANSFER;
    let mode1 = |id: &B32| transfer(json!({ "feeMode": 1, "sponsorRef": h32(id) }));
    let mut s = state();
    allowance(&mut s, &ALLOWANCE, &[bt], flags::COVERS_FAILURES, 10 * E);
    let other_op = [0x78; 32];
    allowance(&mut s, &other_op, &[chain_tx::ops::code::RATING_SET], flags::COVERS_FAILURES, 10 * E);
    let tiny = [0x79; 32];
    allowance(&mut s, &tiny, &[bt], flags::COVERS_FAILURES, 1);
    let no_failures = [0x7a; 32];
    allowance(&mut s, &no_failures, &[bt], 0, 10 * E);
    let hub = hub_on("sponsor-refused", views(&s, true));
    // An allowance that was never set: 0x0306, header field 12.
    let (status, m) = refused(&hub, &mode1(&[0x70; 32]));
    assert_eq!(status, 422);
    assert!(m.starts_with("0x0306 SPONSOR_INVALID") && m.contains("has ended, was revoked"), "{m}");
    // One that doesn't pay for this operation: 0x0308.
    let (status, m) = refused(&hub, &mode1(&other_op));
    assert!(status == 422 && m.starts_with("0x0308 SPONSOR_NOT_ELIGIBLE"), "{m}");
    // A per-action cap below the fee's reservation: 0x0307.
    let (status, m) = refused(&hub, &mode1(&tiny));
    assert!(status == 422 && m.starts_with("0x0307 SPONSOR_CAP"), "{m}");
    // One that doesn't pay a failure, with a signer whose wallet can't:
    // 0x0305, detail 0.
    let (status, m) = refused(&hub, &mode1(&no_failures));
    assert!(status == 422 && m.starts_with("0x0305 FEE_UNCOVERED, detail 0:"), "{m}");
    // A rule set that doesn't open sponsorship: step 5's 0x0309.
    let closed = hub_on("sponsor-closed", views(&s, false));
    let (status, m) = refused(&closed, &mode1(&ALLOWANCE));
    assert!(status == 422 && m.starts_with("0x0309"), "{m}");
    // The request's own form: 400.
    for bad in [
        json!({ "feeMode": 1 }),
        json!({ "feeMode": 1, "sponsorRef": h(&SPONSOR) }),
        json!({ "feeMode": 3, "sponsorRef": h32(&ALLOWANCE) }),
        json!({ "feeMode": 4 }),
    ] {
        assert_eq!(post(&hub, "/v1/draft", &transfer(bad.clone())).status, 400, "{bad}");
    }
}

#[test]
fn a_mode_1_failure_its_allowance_doesnt_pay_names_the_wallet_that_would() {
    let bt = chain_tx::ops::code::BALANCE_TRANSFER;
    let mut s = state();
    allowance(&mut s, &ALLOWANCE, &[bt], 0, 10 * E);
    money::credit(&mut s, HolderKind::Address, &address_word(&signer().address()), &cur(), 5 * E).unwrap();
    let hub = hub_on("sponsor-second", views(&s, true));
    let r = post(&hub, "/v1/draft", &transfer(json!({ "feeMode": 1, "sponsorRef": h32(&ALLOWANCE) })));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let p = &r.json()["data"]["feePayer"];
    assert_eq!((&p["paysFailure"], &p["mode"]), (&json!(false), &json!(1)));
    assert_eq!(p["failurePayer"], json!({ "kind": "wallet", "account": h(&signer().address()) }));
}

#[test]
fn a_mode_2_draft_asks_the_sponsor_and_submits_with_both_signatures() {
    let (w, sp) = (signer(), sponsor_wallet());
    let mut s = state();
    money::credit(&mut s, HolderKind::Address, &address_word(&sp.address()), &cur(), 5 * E).unwrap();
    let hub = hub_on("sponsor-mode2", views(&s, true));
    let r = post(&hub, "/v1/draft", &transfer(json!({ "feeMode": 2, "sponsorRef": h(&sp.address()) })));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let hd = &d["envelope"]["header"];
    assert_eq!((&hd["feeMode"], &hd["sponsorRef"]), (&json!(2), &json!(h32(&address_word(&sp.address())))));
    assert_eq!(
        d["signatures"],
        json!([ { "role": 0, "keyType": 1, "signer": h(&w.address()) },
                { "role": 1, "keyType": 1, "signer": h(&sp.address()) } ])
    );
    assert_eq!(
        d["feePayer"],
        json!({ "kind": "sponsor", "mode": 2, "account": h(&sp.address()), "allowanceId": null,
                "paysFailure": true, "failurePayer": null })
    );
    // What the sponsor signs: SponsorApproval(txId, maxFee), and its digest.
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let max_fee: u128 = hd["maxFee"].as_str().unwrap().parse().unwrap();
    let digest = chain_tx::sponsor::approval_digest(&NID, &tx_id, max_fee);
    let ap = &d["sponsorApproval"];
    assert_eq!(ap["digest"], h32(&digest));
    assert_eq!(ap["typedData"]["primaryType"], "SponsorApproval");
    assert_eq!(ap["typedData"]["domain"]["salt"], h32(&NID));
    assert_eq!(ap["typedData"]["message"], json!({ "txId": h32(&tx_id), "maxFee": max_fee.to_string() }));
    assert_eq!(
        ap["typedData"]["types"]["SponsorApproval"],
        json!([ { "name": "txId", "type": "bytes32" }, { "name": "maxFee", "type": "uint128" } ])
    );
    // The submit: the signer's signature, then the sponsor's, its role left
    // out (entry 1 of a mode-2 transaction is the sponsor's).
    hub.set_driver(driver(tx_id));
    let signed = json!({
        "unsigned": d["unsigned"],
        "signatures": [ { "role": 0, "keyType": 1, "sig": h(&w.sign(&tx_id)) }, { "sig": h(&sp.sign(&digest)) } ],
    });
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["txId"], d["txId"]);
    // The sponsor's signature over the txId alone, not the approval: 0x0201
    // naming entry 2.
    let wrong = json!({
        "unsigned": d["unsigned"],
        "signatures": [ { "sig": h(&w.sign(&tx_id)) }, { "role": 1, "sig": h(&sp.sign(&tx_id)) } ],
    });
    let r = post(&hub, "/v1/submit", &wrong);
    assert_eq!(r.status, 422, "{}", r.json());
    // A sponsor whose wallet can't hold the reservation: 0x0305, header
    // field 12, before anything is signed.
    let poor = Wallet::from_seed(b"api mode empty sponsor");
    let (status, m) = refused(&hub, &transfer(json!({ "feeMode": 2, "sponsorRef": h(&poor.address()) })));
    assert!(status == 422 && m.starts_with("0x0305 FEE_UNCOVERED") && m.contains("sponsor's wallet"), "{m}");
}

/// 0x0309's words say why the fee mode is refused (P61 "Fee sponsors"):
/// a PENDING_CLAIM in fee mode 1 on a chain where sponsorship is open is an
/// operation no sponsor pays for; fee mode 2 where only mode 1 is open is a
/// kind the chain doesn't take yet; a chain that opens neither hasn't
/// opened sponsorship.
#[test]
fn a_refused_fee_mode_says_why() {
    let mut s = state();
    allowance(&mut s, &ALLOWANCE, &[chain_tx::ops::code::BALANCE_TRANSFER], flags::COVERS_FAILURES, 10 * E);
    let open = hub_on(
        "sponsor-words-open",
        views_with(&s, |r| chain_tx::held_transfers::opened(chain_tx::sponsor::opened(r, true), 11)),
    );
    let claim = json!({
        "opType": "PENDING_CLAIM",
        "signer": h(&signer().address()),
        "body": { "pendingIds": [h32(&[0x61; 32])] },
        "feeMode": 1,
        "sponsorRef": h32(&ALLOWANCE),
    });
    let (status, m) = refused(&open, &claim);
    assert_eq!(status, 422, "{m}");
    assert!(m.starts_with("0x0309") && m.contains("A sponsor can't pay the fee for this kind of transaction."), "{m}");
    // Mode 2 where only mode 1 is open.
    let mode1_only = hub_on("sponsor-words-mode1", views_with(&s, |r| chain_tx::sponsor::opened(r, false)));
    let (status, m) = refused(&mode1_only, &transfer(json!({ "feeMode": 2, "sponsorRef": h(&SPONSOR) })));
    assert_eq!(status, 422, "{m}");
    assert!(m.starts_with("0x0309") && m.contains("The chain doesn't take this kind of sponsored fee yet."), "{m}");
    // Neither mode open.
    let closed = hub_on("sponsor-words-closed", views(&s, false));
    let (status, m) = refused(&closed, &transfer(json!({ "feeMode": 1, "sponsorRef": h32(&ALLOWANCE) })));
    assert_eq!(status, 422, "{m}");
    assert!(m.starts_with("0x0309") && m.contains("The chain doesn't take sponsored fees yet."), "{m}");
    // The four sentences by operation, mode and the modes open.
    use crate::api_mode::draft::fee_mode_words;
    use chain_tx::ops::code;
    for (op, mode, modes, words) in [
        (
            code::IDENTITY_JOIN,
            2,
            &[1, 2, 3][..],
            "A sponsor who signs the transaction can't pay for joining an identity. A sponsorship allowance can.",
        ),
        (code::AWARD_CLAIM, 2, &[1, 2, 3][..], "A sponsor can't pay the fee for this kind of transaction."),
        (code::BALANCE_TRANSFER, 2, &[1, 3][..], "The chain doesn't take this kind of sponsored fee yet."),
        (code::BALANCE_TRANSFER, 1, &[3][..], "The chain doesn't take sponsored fees yet."),
    ] {
        assert_eq!(fee_mode_words(op, mode, modes), words, "0x{op:04X} in mode {mode}");
    }
}

/// From rule version 12 a mode-2 draft whose sponsor's wallet has rules is
/// refused before anything is signed, as step 9 refuses it: 0x0306, with
/// words that point to an allowance. Any record at the sponsor's
/// AccountPolicy counts, one no reader decodes too. Under rule version 11
/// the same draft is made. A sponsor with no rules is drafted under both,
/// its maxWork 3,700 higher from rule version 12 (the read's present
/// price in step 9's bound).
#[test]
fn a_mode_2_draft_whose_sponsor_has_rules_is_refused_from_rule_version_12() {
    let sp = sponsor_wallet();
    let protected = Wallet::from_seed(b"api mode mode-2 sponsor with rules");
    let mut s = state();
    for w in [&sp, &protected] {
        money::credit(&mut s, HolderKind::Address, &address_word(&w.address()), &cur(), 5 * E).unwrap();
    }
    let mut value = chain_state::keys::family::ACCOUNT_POLICY.to_be_bytes().to_vec();
    value.extend_from_slice(&[0x00, 0x02, 0xff, 0xff]);
    chain_state::state::StateWrite::set(&mut s, &chain_exec::wallet::key(&protected.address()), value).unwrap();
    let rv11 = hub_on("sponsor-rules-11", views(&s, true));
    let refusing = views_with(&s, |r| chain_tx::sponsor::opened(r, true).with_mode2_no_rules());
    let rv12 = hub_on("sponsor-rules-12", refusing);
    let mode2 = |w: &Wallet| transfer(json!({ "feeMode": 2, "sponsorRef": h(&w.address()) }));
    let r = post(&rv11, "/v1/draft", &mode2(&protected));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let (status, m) = refused(&rv12, &mode2(&protected));
    assert_eq!(status, 422, "{m}");
    assert!(m.starts_with("0x0306 SPONSOR_INVALID") && m.contains("has its own rules"), "{m}");
    let max_work = |hub: &Hub| -> u64 {
        let r = post(hub, "/v1/draft", &mode2(&sp));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"]["envelope"]["header"]["maxWork"].as_str().unwrap().parse().unwrap()
    };
    assert_eq!(max_work(&rv12) - max_work(&rv11), 3_700);
}

/// For a signer whose wallet has no rules, `POST /v1/describe` runs no
/// sponsor check under rule version 11 or 12: it leaves a sponsored fee to
/// step 9. So its answer for a mode-2 transaction whose sponsor's wallet
/// has rules is the same under both, window aside, and names no 0x0306,
/// while the draft and the block refuse it from 12. This signer's rule is
/// kind "one", which runs no fee step.
#[test]
fn describe_reads_a_mode_2_sponsor_with_rules_alike_under_rule_versions_11_and_12() {
    let w = signer();
    let protected = Wallet::from_seed(b"api mode mode-2 sponsor with rules, described");
    let mut s = state();
    money::credit(&mut s, HolderKind::Address, &address_word(&protected.address()), &cur(), 5 * E).unwrap();
    let mut value = chain_state::keys::family::ACCOUNT_POLICY.to_be_bytes().to_vec();
    value.extend_from_slice(&[0x00, 0x02, 0xff, 0xff]);
    chain_state::state::StateWrite::set(&mut s, &chain_exec::wallet::key(&protected.address()), value).unwrap();
    let rv11 = hub_on("sponsor-describe-11", views(&s, true));
    let refusing = views_with(&s, |r| chain_tx::sponsor::opened(r, true).with_mode2_no_rules());
    let rv12 = hub_on("sponsor-describe-12", refusing);
    let r = post(&rv11, "/v1/draft", &transfer(json!({ "feeMode": 2, "sponsorRef": h(&protected.address()) })));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let req = json!({ "unsigned": d["unsigned"], "signatures": [ { "sig": h(&w.sign(&tx_id)) } ] });
    let described = |hub: &Hub| -> J {
        let r = post(hub, "/v1/describe", &req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let mut data = r.json()["data"].clone();
        data.as_object_mut().unwrap().remove("window");
        data
    };
    let (at11, at12) = (described(&rv11), described(&rv12));
    assert_eq!(at12, at11);
    assert!(!at12.to_string().contains("0x0306"), "{at12}");
}

/// The views of `s` under the wallet rules' row (the shared accounts row
/// with the passkeys and the wallet rules), both sponsor modes open; with
/// `no_rules`, rule version 12's refusal of a mode-2 sponsor with rules.
fn wallet_rules_views(s: &State, no_rules: bool) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_multisig_preview();
        let mut d = Definition::of(&r);
        chain_tx::passkeys::open(&mut d);
        chain_tx::wallet_rules::open(&mut d);
        r.define(&d);
        let r = chain_tx::sponsor::opened(r, true);
        if no_rules {
            r.with_mode2_no_rules()
        } else {
            r
        }
    });
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// For a signer that is a wallet with rules, in mode 2 with a sponsor whose
/// wallet has rules (P61 1.34): describe's wallet rule
/// checks the signer's own rules alike under rule versions 11 and 12, and
/// its fee step (`feeStep`, step 9's fee checks as a draft runs them,
/// `fees::sponsor::draft_checks`) passes under 11 and, from 12, names
/// 0x0306 for the sponsor, header field 12, as the draft refuses it.
/// Everything else in the answer is the same, window aside.
#[test]
fn describe_names_a_mode_2_sponsor_with_rules_at_its_fee_step_for_a_signer_whose_wallet_has_rules() {
    let w = signer();
    let backup = Wallet::from_seed(b"api mode sponsored signer's backup key");
    let protected = Wallet::from_seed(b"api mode mode-2 sponsor with rules, for a signer with rules");
    let mut s = state();
    for x in [&w, &protected] {
        money::credit(&mut s, HolderKind::Address, &address_word(&x.address()), &cur(), 50 * E).unwrap();
    }
    let member = |x: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&x.address()) };
    let one = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let both = || PolicyNode::new(node::ALL, vec![0, 1], vec![]);
    let own_rules = WalletPolicy::from_rules(
        vec![member(&w), member(&backup)],
        vec![
            (class::MONEY, vec![one(0), one(1), both()]),
            (class::POLICY, vec![one(0), one(1), both()]),
            (class::RECOVERY, vec![one(1)]),
            (class::EVERYDAY, vec![one(0)]),
            (class::STOP, vec![one(0), one(1), both()]),
        ],
        100 * E,
        7,
    );
    chain_exec::wallet::put(&mut s, &w.address(), &WalletRecord::first(own_rules), false).unwrap();
    let mut value = chain_state::keys::family::ACCOUNT_POLICY.to_be_bytes().to_vec();
    value.extend_from_slice(&[0x00, 0x02, 0xff, 0xff]);
    chain_state::state::StateWrite::set(&mut s, &chain_exec::wallet::key(&protected.address()), value).unwrap();
    let rv11 = hub_on("sponsor-describe-ruled-11", wallet_rules_views(&s, false));
    let rv12 = hub_on("sponsor-describe-ruled-12", wallet_rules_views(&s, true));
    let mode2 = transfer(json!({ "feeMode": 2, "sponsorRef": h(&protected.address()) }));
    let r = post(&rv11, "/v1/draft", &mode2);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let (status, m) = refused(&rv12, &mode2);
    assert!(status == 422 && m.starts_with("0x0306 SPONSOR_INVALID"), "{m}");
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let req = json!({ "unsigned": d["unsigned"], "signatures": [ { "sig": h(&w.sign(&tx_id)) } ] });
    let described = |hub: &Hub| -> J {
        let r = post(hub, "/v1/describe", &req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let mut data = r.json()["data"].clone();
        data.as_object_mut().unwrap().remove("window");
        data
    };
    let (at11, at12) = (described(&rv11), described(&rv12));
    assert_eq!((at12["walletPolicy"].clone(), at12["rule"]["kind"].clone()), (json!(true), json!("wallet")));
    let step = |a: &J| {
        let f = &a["rule"]["feeStep"];
        (f["ok"].clone(), f["code"].clone(), f["name"].clone(), f["detail"].clone())
    };
    assert_eq!(step(&at11), (json!(true), J::Null, J::Null, J::Null), "{at11}");
    assert_eq!(step(&at12), (json!(false), json!("0x0306"), json!("SPONSOR_INVALID"), json!(17_563_648)), "{at12}");
    let without_fee_step = |a: &J| {
        let mut a = a.clone();
        a["rule"].as_object_mut().unwrap().remove("feeStep");
        a
    };
    assert_eq!(without_fee_step(&at12), without_fee_step(&at11));
}
