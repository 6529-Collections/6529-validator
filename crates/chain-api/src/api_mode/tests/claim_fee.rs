//! How a claim pays its fee before the node checks the claim itself.
use super::*;
use chain_state::keys::HolderKind;
use chain_tx::{r19_bridge, standing};

fn view(rules: &Rules, funded: bool) -> Views {
    let mut s = state();
    if funded {
        for (kind, owner) in [(HolderKind::Principal, pid(1)), (HolderKind::Address, address_word(&wallet(1)))] {
            chain_exec::money::credit(&mut s, kind, &owner, &rules.currency_asset, 100 * 10u128.pow(18)).unwrap();
        }
    }
    views_with(&s, None, schedule().map_rule_sets(|_| rules.clone()))
}

fn claims() -> [J; 3] {
    let standing = json!({
        "opType": standing::CLAIM, "principal": h32(&pid(1)), "signer": h(&wallet(1)),
        "body": {"items": [{"standingId": h32(&[7; 32]), "day": 0}], "evidence": "0x"}
    });
    let currency = json!({
        "opType": r19_bridge::CLAIM, "signer": h(&wallet(1)),
        "body": {"lockId": h32(&[8; 32]), "preimage": h32(&[9; 32])}
    });
    let mut asset = currency.clone();
    asset["principal"] = json!(h32(&pid(1)));
    [standing, currency, asset]
}

#[test]
fn only_claims_paid_from_the_proceeds_omit_the_account() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut rules = Rules::rule19_devnet(NID);
        if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            rules.currency_asset = chain_tx::ids::asset_6529();
        }
        let [standing, currency, asset] = claims();
        for funded in [false, true] {
            let v = view(&rules, funded);
            let payer = |req: &J| {
                let d = draft::build_draft(&v, req.as_object().unwrap(), None).unwrap();
                assert_eq!(d["envelope"]["header"]["ruleVersion"], version);
                assert_eq!(d["envelope"]["header"]["feeMode"], 3);
                assert!(d["fee"]["worst"].as_str().unwrap().parse::<u128>().unwrap() > 0);
                let request = json!({"unsigned": d["unsigned"]});
                let description = crate::api_mode::policy::describe(&v, request.as_object().unwrap(), None).unwrap();
                let inspect = |v: &Views| crate::api_mode::policy::describe(v, request.as_object().unwrap(), None);
                assert!(inspect(&view(&Rules::v1(NID), funded)).is_err());
                let mut foreign = view(&rules, funded);
                foreign.network_id = [0x68; 32];
                assert!(inspect(&foreign).is_err());
                assert_eq!(description["fee"].get("payer").unwrap(), d.get("feePayer").unwrap());
                d.get("feePayer").unwrap().clone()
            };
            // The node can draft a claim before it sees the lock or standing payment.
            assert_eq!(payer(&standing), J::Null);
            assert_eq!(payer(&currency), J::Null);
            let account = if funded {
                json!({"kind": "identity", "account": h32(&pid(1))})
            } else {
                json!({"kind": "wallet", "account": h(&wallet(1))})
            };
            assert_eq!(payer(&asset), account);
            let refund =
                json!({"opType": r19_bridge::REFUND, "signer": h(&wallet(1)), "body": {"lockId": h32(&[8; 32])}});
            assert_eq!(payer(&refund), json!({"kind": "wallet", "account": h(&wallet(1))}));
        }
    }
}

#[test]
fn a_payer_hint_does_not_open_a_claim_or_approve_a_sponsor() {
    let old = views_of(&state(), None);
    let v = view(&Rules::rule19_devnet(NID), true);
    for mut req in claims() {
        assert!(draft::build_draft(&old, req.as_object().unwrap(), None).is_err());
        for (mode, sponsor) in [(1, h32(&[5; 32])), (2, h(&wallet(5)))] {
            req["feeMode"] = json!(mode);
            req["sponsorRef"] = json!(sponsor);
            assert!(draft::build_draft(&v, req.as_object().unwrap(), None).is_err());
        }
    }
    let [mut standing, mut currency, _] = claims();
    standing["body"]["items"] = json!("bad list");
    currency["body"]["lockId"] = json!("0x1234");
    for req in [standing, currency] {
        assert!(draft::build_draft(&v, req.as_object().unwrap(), None).is_err());
    }
}
