//! The wallet and index must agree with admission on every exact wire form.
//! Public and earlier schedules keep their own operation lists.
use super::*;
use crate::{send, tx_ops};
use chain_exec::{membership, money, Params};
use chain_tx::{
    actions, devnet,
    envelope::{self, SignedTx, WalletPolicy},
    sig::Native,
};
mod inherited;
#[path = "../../../../chain-tx/tests/common/actions.rs"]
mod samples;

fn calendar() -> &'static Schedule {
    static CLOCK: std::sync::OnceLock<Schedule> = std::sync::OnceLock::new();
    CLOCK.get_or_init(|| actions::calendar(&Rules::v1(actions::NET)))
}

fn check_review(views: &Views, made: &J) {
    let review = json!({"unsigned": made["unsigned"],"signatures":[]});
    let reply = crate::api_mode::policy::describe(views, review.as_object().unwrap(), None)
        .unwrap_or_else(|e| panic!("review {} {e:?}", made["opName"]));
    for name in ["opType", "opVersion", "typedData", "txId"] {
        assert!(!made[name].is_null());
        assert_eq!(reply[name], made[name], "{name}");
    }
    assert_eq!(reply["ready"], false);
    assert_eq!(reply["submit"], json!([]));
}

fn views(w: &Wallet, slot: u64) -> Views {
    let s = calendar().clone();
    let params = Params::lone(s.rules_at(slot).unwrap().clone());
    let mut state = State::new();
    let who = [17; 32];
    typed::put(
        &mut state,
        &keys::identity_import(),
        &IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 },
    )
    .unwrap();
    typed::put(
        &mut state,
        &keys::principal(&who),
        &Principal { anchor: w.address(), status: Principal::ACTIVE, kind: Principal::PERSON, ..Default::default() },
    )
    .unwrap();
    membership::bind(&mut state, &who, &w.address(), membership::VIA_JOINED, 0, 1, params.ptdh()).unwrap();
    for (k, a) in [(keys::HolderKind::Address, w.key_id()), (keys::HolderKind::Principal, who)] {
        money::credit(&mut state, k, &a, &params.currency_asset, 500_000_000_000_000_000_000).unwrap();
    }
    let mut v = views_with(&state, None, s);
    let t = |slot| Point { height: slot, slot, root: [29; 32], time_ms: v.schedule.slot_start_ms(slot).unwrap() };
    v.network_id = actions::NET;
    v.head.at = t(slot - 1);
    v.finalized.at = t(slot - 24);
    v.made_ms = v.head.at.time_ms;
    v
}

#[test]
fn wallet_and_index() {
    let w = Wallet::from_seed(b"wallet confirmation");
    let clock = calendar();
    let slot = clock.slot_at_ms(samples::NOW).unwrap();
    let v = views(&w, slot);
    let before = views(&w, clock.entries().last().unwrap().activation_slot - 1);
    let r = v.schedule.rules_at(slot).unwrap();
    let prior = before.schedule.rules_at(before.head.at.slot + 1).unwrap();
    let list = draft::ops_json(&v).unwrap();
    let earlier = draft::ops_json(&before).unwrap();
    let has = |list: &J, id: u16| list["ops"].as_array().unwrap().iter().any(|j| j["opType"] == id);
    for &id in actions::DIRECT {
        assert!(has(&list, id), "{id:04x}");
        assert!(!has(&earlier, id));
    }
    assert!(!has(&list, actions::REGISTER_END));
    let creates =
        list["ops"].as_array().unwrap().iter().find(|j| j["opType"] == 0x0108 && j["opVersion"] == 2).unwrap();
    assert_eq!(
        creates["variant"]["cases"].as_array().unwrap().iter().filter(|j| j["opType"] == actions::REGISTER_END).count(),
        1
    );
    let mut ids = std::collections::BTreeSet::new();
    let mut covered = std::collections::BTreeMap::new();
    let mut skipped = 0;
    let mut examples = samples::vectors(r);
    examples.extend(samples::next_vectors(r));
    for (n, (code, kind, body)) in examples.into_iter().enumerate() {
        let mut tx = samples::frame(r, &w, code, body, n as u64);
        let id = tx.tx_id().unwrap();
        let signed = w.entry(&id);
        let payload = json!({"unsigned":h(&tx.unsigned_bytes().unwrap()),"signatures":[{"role":signed.role,"keyType":signed.key_type,"sig":h(&signed.sig)}]});
        tx.signatures.push(signed);
        let bytes = tx.encode().unwrap();
        if code == 0x1456 && !kind.starts_with("corrected") || code == 0x142d && kind == "ordinary" {
            assert!(envelope::admit(&bytes, r).is_err());
            assert!(send::draft_data(&tx, r).is_none());
            skipped += 1;
            continue;
        }
        let display = send::draft_data(&tx, r).unwrap_or_else(|| panic!("missing display {code:04X} {kind}"));
        assert_eq!(display["primaryType"], tx.primary_type().unwrap());
        assert_eq!(display["domain"]["salt"], h32(&actions::NET));
        let data = display["message"]["body"].as_object().unwrap();
        assert!(!data.is_empty());
        // Ask the same builder as /v1/draft for a fresh nonce, budget and
        // clock. The wallet signs its result, never the model's sample.
        let input = json!({
            "opType":tx.op_type,"opVersion":tx.op_version,"body":data,
            "signer":h(&w.address()),"principal":h32(&tx.header.principal),
        });
        let req = input.as_object().unwrap();
        assert!(draft::build_draft(&before, req, None).is_err(), "{code:04X} early");
        let made = draft::build_draft(&v, req, None).unwrap_or_else(|e| panic!("{code:04X} {kind} builder {e:?}"));
        check_review(&v, &made);
        assert_eq!(made["typedData"]["message"]["body"], display["message"]["body"]);
        assert_eq!(made["typedData"]["types"], display["types"]);
        let signed_id = chain_tx::hash::unhex32(made["txId"].as_str().unwrap()).unwrap();
        assert!(ids.insert(signed_id), "repeated draft {code:04X} {kind}");
        let reply = json!({"unsigned":made["unsigned"],"signatures":[{"sig":h(&w.sign(&signed_id))}]});
        let signed_bytes = draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap();
        let accepted = envelope::admit(&signed_bytes, r).unwrap();
        assert_eq!(accepted.tx.body, tx.body);
        assert_eq!(signed_id, accepted.tx_id);
        envelope::verify_signature_under(&accepted, None, WalletPolicy::Absent, r, &Native).unwrap();
        println!("DRAFT|{code:04X}|{kind}|{}|{}", h32(&signed_id), signed_bytes.len());
        let response = draft::signed_bytes_at(payload.as_object().unwrap(), Some(r)).unwrap();
        assert_eq!(response, bytes);
        let a = envelope::admit(&response, r).unwrap();
        assert_eq!(a.tx_id, id);
        envelope::verify_signature_under(&a, None, WalletPolicy::Absent, r, &Native).unwrap();
        assert!(envelope::admit(&response, prior).is_err());
        let (op, signers) =
            tx_ops::read_indexed(&bytes, &id, tx.op_type, Some(r)).unwrap_or_else(|| panic!("no read {code:04X}"));
        let op = op.unwrap_or_else(|| panic!("no fields {code:04X}"));
        assert_eq!(signers.len(), 1);
        assert!(tx_ops::read_indexed(&bytes, &[87; 32], tx.op_type, Some(r)).is_none());
        if code == actions::REGISTER_END {
            assert_eq!(tx.op_type, 0x0108);
            assert_eq!(data["opType"], code);
        } else {
            let row = devnet::row(code).unwrap();
            assert!(send::typed_data(&tx).is_none());
            assert!(send::draft_data(&tx, prior).is_none());
            assert_eq!(op.kind, row.name.to_ascii_lowercase());
            let fields = row.fields().unwrap();
            assert_eq!(data.len(), fields.len());
            assert!(fields.iter().all(|(k, _)| data.contains_key(*k)));
            for (k, f) in &op.fields {
                if k != "detailsOmitted" {
                    assert_eq!(&data[k], f)
                }
            }
            for k in ["salt", "receipt", "signedLeaf", "inclusion", "sigA", "sigB", "objectA", "objectB"] {
                assert!(!op.fields.contains_key(k))
            }
        }
        println!("CONFIRM|{code:04X}|{kind}|{}|{}|{}", display["primaryType"], data.len(), op.fields.len());
        *covered.entry(code).or_insert(0) += 1;
    }
    assert_eq!(skipped, 3);
    assert_eq!(covered.len(), 43);
    assert!(covered.values().all(|n| *n == 2));
}
