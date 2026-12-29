//! The same two keys can sign for one identity, two members of a shared
//! account or a shared account's single protected member. Read the actor
//! and both levels of policy from each request's own captured state.
use super::*;
use chain_exec::typed::{self, Principal};
use chain_state::keys;
use chain_tx::{header::ROLE_COSIGNER, shared::class};

mod threshold;

pub(super) fn review(v: &Views, a: &envelope::Admitted, made: &J, wire: &[u8], receipt: TxOutcome) -> &'static str {
    let tx = &a.tx;
    let hd = &tx.header;
    let s = &v.head.state;
    let slot = v.head.at.slot + 1;
    let r = v.schedule.rules_at(slot).unwrap();
    assert!(actions::active(r));
    assert_eq!((tx.network_id, tx.op_version), (actions::NET, 1));
    assert_eq!((hd.auth_ref, hd.fee_mode, hd.sponsor_ref), (ZERO32, 3, ZERO32));
    assert_eq!(hd.key_id, opening::addr(3));
    assert_eq!(tx.signatures.len(), 2);
    assert!(tx.signatures[0] == opening::wallet(3).entry(&a.tx_id));
    let mut second = opening::wallet(4).entry(&a.tx_id);
    second.role = ROLE_COSIGNER;
    assert!(tx.signatures[1] == second);
    let actor: Principal = typed::get(s, &keys::principal(&hd.principal)).unwrap();
    let shared = actor.kind == Principal::SHARED;
    let key = opening::wallet(3).address();
    let guarded = chain_exec::wallet::in_force_in(s, r, &key, v.made_ms).unwrap().is_some();
    let route = match (actor.kind, guarded, tx.op_type) {
        (Principal::PERSON, true, 0x1889 | 0x188C) => {
            assert_eq!(hd.principal, opening::person(3));
            "protected-wallet"
        }
        (Principal::SHARED, true, 0x1889 | 0x188C) => "shared-member",
        (Principal::SHARED, false, _) => "shared-pair",
        _ => panic!("unrecognized authority for {:04X}", tx.op_type),
    };
    if shared {
        assert!(!a.shared_account_allowed());
        assert!(a.shared_account_allowed_in(r));
        let mut prefix = r.clone();
        prefix.action_prefix = true;
        assert!(!a.shared_account_allowed_in(&prefix));
        if tx.op_type == 0x188A {
            assert!(matches!(tx.body.as_struct().unwrap()[3].as_uint(), Some(2 | 3)));
        }
    }
    assert_eq!(chain_tx::cosign::p_class(a, false), class::MONEY);

    let mut one = tx.clone();
    one.signatures.pop();
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let Err(chain_exec::Fail::Rule(reason)) =
        chain_exec::tx::admit_signed_at(s, &one.encode().unwrap(), r, &block, &Native)
    else {
        panic!("one key must fail the two-key rule")
    };
    assert_eq!(reason, chain_tx::Reject::signatures(chain_tx::codes::SIGNER_THRESHOLD, 0));
    let incomplete = fixture::describe(v, &one).unwrap();
    assert_eq!(incomplete["complete"], false);
    assert_eq!(incomplete["ready"], false);

    assert!(envelope::check_window(hd, v.schedule.slot_start_ms(slot).unwrap()).is_ok());
    check_authority(v, a, &actor, guarded);
    let signed = split_input(tx, &made["unsigned"]);
    let reviewed = policy::describe(v, signed.as_object().unwrap(), None).unwrap();
    assert_eq!(reviewed["typedData"], made["typedData"]);
    assert_eq!(reviewed["txId"], made["txId"]);
    assert_eq!(reviewed["principal"]["id"], h32(&hd.principal));
    assert_eq!(reviewed["principal"]["kind"], if shared { "shared" } else { "identity" });
    assert_eq!(reviewed["entry0"], h(&key));
    assert_eq!(reviewed["walletPolicy"], guarded);
    let namespace = if shared { ZERO32 } else { hd.key_id };
    let next = chain_exec::nonce::expected(s, &hd.principal, &namespace, 0).unwrap();
    assert_eq!((hd.nonce_lane, hd.nonce), (0, next));
    assert_eq!(reviewed["nonce"]["next"], next.to_string());
    assert_eq!(reviewed["nonce"]["state"], "ready");
    if shared && guarded {
        // The original principal-only check is still closed. Only the
        // admitted trial body and its actual wallet keys may pass.
        let old = chain_exec::signer::with_account_in(s, r, &hd.principal, &actor, v.made_ms, |account, _| {
            envelope::check_signers_governed_in(a, &[], account, false, r.ptdh_classes())
        });
        let Err(chain_exec::Fail::Rule(e)) = old else { panic!("legacy check must refuse the principal") };
        assert_eq!(e, chain_tx::Reject::header(chain_tx::codes::KEY_NOT_BOUND, 2));
        let end = v.schedule.entries().last().unwrap().activation_slot;
        let previous = v.schedule.rules_at(end - 1).unwrap();
        assert!(!a.shared_account_allowed_in(previous));
        assert!(envelope::admit(wire, previous).is_err());
        assert_eq!(incomplete["rule"]["principalAlone"]["code"], "0x0212");
        let mut outsider = tx.clone();
        outsider.signatures[1].sig = opening::wallet(5).entry(&a.tx_id).sig;
        let wrong = split_input(&outsider, &made["unsigned"]);
        let denied = policy::describe(v, wrong.as_object().unwrap(), None).unwrap();
        assert_eq!(denied["signatures"][1]["problem"], "not_member");
        assert_eq!(denied["complete"], false);
        assert_eq!(denied["ready"], false);
        let alone = &reviewed["rule"]["principalAlone"];
        assert_eq!(alone["ok"], true);
        assert!(alone["code"].is_null());
    }
    assert_eq!(reviewed["complete"], true);
    assert_eq!(reviewed["workOk"], true);
    assert_eq!(reviewed["window"]["state"], "open");
    assert_eq!(reviewed["ready"], true);
    check_members(&reviewed, guarded);
    let reply = json!({"unsigned":made["unsigned"],"signatures":reviewed["submit"]});
    assert!(draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap() == wire);
    let (checked, out) = execute(s, block, r, wire);
    assert_eq!(checked.tx_id, a.tx_id);
    assert_eq!((out.code, out.detail, out.ru_used), (receipt.code, receipt.detail, receipt.ru_used));
    assert_eq!(out.fee.unwrap().charge, receipt.fee_paid);
    let mut after = s.fork();
    after.apply(&out.diff).unwrap();
    assert_eq!(chain_exec::nonce::expected(&after, &hd.principal, &namespace, 0).unwrap(), next + 1);
    let held = chain_exec::money::balance(s, keys::HolderKind::Principal, &hd.principal, &r.currency_asset).unwrap();
    let (payer, id) =
        if held == 0 { ("wallet", h(&key)) } else { (if shared { "shared" } else { "identity" }, h32(&hd.principal)) };
    assert_eq!(reviewed["fee"]["payer"], json!({"kind":payer,"account":id}));
    println!(
        "COSIGNED|{:04X}|1|{route}|{}|{payer}|{:04X}|{}|{}|{}",
        tx.op_type,
        h32(&hd.principal),
        reason.code,
        reviewed["ready"],
        receipt.fee_paid,
        h32(&a.tx_id)
    );
    route
}

// The joint calendar counts roles 0 and 2 through wallet co-signing.
// Ask step 9 for the actual members, independently of the wallet's view.
fn check_authority(v: &Views, a: &envelope::Admitted, actor: &Principal, guarded: bool) {
    use chain_exec::{cosign, signer::Signer};
    use chain_tx::cosign::How;

    let s = &v.head.state;
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let first = opening::wallet(3).address();
    let second = opening::wallet(4).address();
    let ctx = cosign::context(s, r, a, actor, &[second], &[], v.made_ms).unwrap();
    let verdict = cosign::resolve(s, r, a, actor, ctx.as_ref(), Some(first), &[second], &[]).unwrap();
    if actor.kind == Principal::PERSON {
        assert!(verdict.is_none());
        return;
    }
    let (signer, step) = verdict.unwrap();
    assert!(step.shared);
    assert_eq!(signer, Signer::Member { address: first });
    assert_eq!(step.verdict.payer, first);
    assert!(step.verdict.named.is_empty());
    assert!(!step.verdict.fee_allowance);
    if guarded {
        assert_eq!(step.verdict.how, [(0, How::Money)]);
        assert_eq!(step.verdict.payer_keys, [first, second]);
    } else {
        assert_eq!(step.verdict.how, [(0, How::Own), (1, How::Own)]);
        assert!(step.verdict.payer_keys.is_empty());
    }
}

fn check_members(reviewed: &J, guarded: bool) {
    let rule = &reviewed["rule"];
    let first = h(&opening::wallet(3).address());
    let second = h(&opening::wallet(4).address());
    let keys = [&first, &second];
    // The surface lists the two keys of a protected wallet, or the two
    // individual account members. Native admission distinguishes the two.
    assert_eq!(rule["class"], "money");
    if guarded {
        assert_eq!(rule["kind"], "wallet");
        assert_eq!(rule["wallet"], first);
        assert_eq!(rule["verdict"]["ok"], true);
    } else {
        assert_eq!(rule["kind"], "rule");
        assert_eq!(rule["meets"], true);
        assert_eq!(rule["entry0Member"], true);
        assert_eq!(rule["fewest"], 2);
        assert_eq!(rule["most"], 2);
    }
    let signatures = reviewed["signatures"].as_array().unwrap();
    let members = rule["members"].as_array().unwrap();
    assert_eq!((signatures.len(), members.len()), (2, 2));
    for (i, addr) in keys.into_iter().enumerate() {
        let item = &signatures[i];
        assert_eq!(item["address"], *addr);
        assert_eq!(item["role"], [ROLE_SIGNER, ROLE_COSIGNER][i]);
        assert_eq!(item["ok"], true);
        let m = members.iter().find(|row| row["address"] == *addr).unwrap();
        assert_eq!(m["signed"], true);
        assert_eq!(m["entry0"], i == 0);
    }
}
